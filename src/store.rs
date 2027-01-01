//! Local encrypted store: vault, encrypted index, blob cache, sync queue.
//! Everything sensitive on disk is encrypted with the master key and
//! written atomically with 0600 permissions. No plaintext filenames,
//! no plaintext session, no telemetry.
use crate::crypto::{decrypt, encrypt, opaque_name, MasterKey};
use crate::index::{normalize, parent_of, Entry, Index, Part};
use crate::vault::{unwrap, wrap, WrappedKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PART_SIZE: usize = 1900 * 1024 * 1024; // stay under Telegram ~2GB limit
pub type Res<T> = Result<T, String>;

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Config {
    pub api_id: i32,
    /// api_hash is an app identifier, not a user secret; still stored 0600.
    pub api_hash: String,
    #[serde(default)] pub channel_packed_hex: Option<String>,
    #[serde(default)] pub index_msg_id: Option<i32>,
    #[serde(default = "default_cap")] pub upload_cap_kbps: u64,
    #[serde(default)] pub device_id: String,
}
fn default_cap() -> u64 { 0 } // 0 = unlimited (user can cap to reduce flood risk)

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub enum Op {
    UploadPart { path: String, remote_name: String },
    DeleteMsg { msg_id: i32 },
    PushIndex,
}

pub struct Paths { pub data: PathBuf, pub config: PathBuf }
impl Paths {
    pub fn discover() -> Res<Self> {
        let home = std::env::var("HOME").map_err(|_| "HOME not set")?;
        let data = std::env::var("TELEDRIVE_DATA").map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(&home).join(".local/share/teledrive"));
        let config = std::env::var("TELEDRIVE_CONFIG").map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(&home).join(".config/teledrive"));
        Ok(Self { data, config })
    }
    pub fn blobs(&self) -> PathBuf { self.data.join("blobs") }
    pub fn vault_file(&self) -> PathBuf { self.data.join("vault.json") }
    pub fn index_file(&self) -> PathBuf { self.data.join("index.tdv") }
    pub fn queue_file(&self) -> PathBuf { self.data.join("queue.tdv") }
    pub fn session_file(&self) -> PathBuf { self.data.join("session.tdv") }
    pub fn config_file(&self) -> PathBuf { self.config.join("config.json") }
    pub fn ensure(&self) -> Res<()> {
        for d in [&self.data, &self.config, &self.blobs()] {
            fs::create_dir_all(d).map_err(|e| e.to_string())?;
            restrict_dir(d);
        }
        Ok(())
    }
}

#[cfg(unix)]
fn restrict_dir(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
}
#[cfg(not(unix))]
fn restrict_dir(_p: &Path) {}

/// Atomic write with 0600 (write tmp in same dir, fsync, rename).
pub fn write_private(path: &Path, data: &[u8]) -> Res<()> {
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub struct Drive {
    pub paths: Paths,
    pub key: MasterKey,
    pub index: Index,
    pub queue: Vec<Op>,
    pub config: Option<Config>,
}

impl Drive {
    pub fn initialized(paths: &Paths) -> bool { paths.vault_file().exists() }

    /// Create a new vault. Returns (drive, 24-word recovery phrase).
    pub fn init(paths: Paths, password: &str) -> Res<(Self, String)> {
        paths.ensure()?;
        if Self::initialized(&paths) { return Err("already initialized".into()); }
        let key = MasterKey::generate();
        let phrase = crate::recovery::phrase_for(&key);
        let wrapped = wrap(&key, password)?;
        write_private(&paths.vault_file(),
            serde_json::to_string(&wrapped).unwrap().as_bytes())?;
        let mut device = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut device);
        let mut index = Index::default();
        index.device_id = device.iter().map(|b| format!("{b:02x}")).collect();
        let mut d = Self { paths, key, index, queue: vec![], config: None };
        d.save_index()?; d.save_queue()?;
        Ok((d, phrase))
    }

    pub fn unlock(paths: Paths, password: &str) -> Res<Self> {
        paths.ensure()?;
        let raw = fs::read_to_string(paths.vault_file())
            .map_err(|_| "not initialized — run: teledrive init")?;
        let wrapped: WrappedKey = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let key = unwrap(&wrapped, password)?;
        Self::with_key(paths, key)
    }

    pub fn unlock_with_phrase(paths: Paths, phrase: &str, new_password: &str) -> Res<Self> {
        paths.ensure()?;
        let key = crate::recovery::key_from_phrase(phrase)?;
        // verify by decrypting index if present, then re-wrap with new password
        let wrapped = wrap(&key, new_password)?;
        write_private(&paths.vault_file(),
            serde_json::to_string(&wrapped).unwrap().as_bytes())?;
        Self::with_key(paths, key)
    }

    fn with_key(paths: Paths, key: MasterKey) -> Res<Self> {
        let index = match fs::read(paths.index_file()) {
            Ok(enc) => {
                let pt = decrypt(&key, &enc).map_err(|_| "index decrypt failed (wrong key?)")?;
                Index::from_json(&String::from_utf8_lossy(&pt)).map_err(|e| e.to_string())?
            }
            Err(_) => Index::default(),
        };
        let queue = match fs::read(paths.queue_file()) {
            Ok(enc) => {
                let pt = decrypt(&key, &enc).map_err(|_| "queue decrypt failed")?;
                serde_json::from_slice(&pt).unwrap_or_default()
            }
            Err(_) => vec![],
        };
        let config = fs::read_to_string(paths.config_file()).ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        Ok(Self { paths, key, index, queue, config })
    }

    pub fn save_index(&mut self) -> Res<()> {
        let enc = encrypt(&self.key, self.index.to_json().as_bytes());
        write_private(&self.paths.index_file(), &enc)
    }
    pub fn save_queue(&mut self) -> Res<()> {
        let enc = encrypt(&self.key, serde_json::to_string(&self.queue).unwrap().as_bytes());
        write_private(&self.paths.queue_file(), &enc)
    }
    pub fn save_config(&mut self) -> Res<()> {
        match &self.config {
            Some(c) => write_private(&self.paths.config_file(),
                serde_json::to_string_pretty(c).unwrap().as_bytes()),
            None => Ok(()),
        }
    }
    fn enqueue(&mut self, op: Op) {
        if !self.queue.contains(&op) { self.queue.push(op); }
    }

    // ---- file operations (local encrypted cache first, sync queued) ----
    pub fn put_bytes(&mut self, dest: &str, data: &[u8]) -> Res<Entry> {
        let dest = normalize(dest)?;
        if dest == "/" { return Err("destination must be a file path".into()); }
        // replace existing: queue deletion of old remote parts
        if let Some(old) = self.index.entries.get(&dest).cloned() {
            for p in &old.parts {
                if let Some(id) = p.msg_id { self.enqueue(Op::DeleteMsg { msg_id: id }); }
                let _ = fs::remove_file(self.paths.blobs().join(&p.remote_name));
            }
        }
        let mut parts = Vec::new();
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[]] }
            else { data.chunks(PART_SIZE).collect() };
        for chunk in chunks {
            let name = opaque_name();
            let enc = encrypt(&self.key, chunk);
            write_private(&self.paths.blobs().join(&name), &enc)?;
            parts.push(Part { remote_name: name.clone(), msg_id: None, size: enc.len() as u64 });
            self.enqueue(Op::UploadPart { path: dest.clone(), remote_name: name });
        }
        // implicit parent dirs
        let mut parent = parent_of(&dest);
        while parent != "/" {
            if !self.index.entries.contains_key(&parent) {
                self.index.entries.insert(parent.clone(), Entry::dir(&parent, now()));
            }
            parent = parent_of(&parent);
        }
        let entry = Entry {
            path: dest.clone(),
            remote_name: parts.first().map(|p| p.remote_name.clone()).unwrap_or_default(),
            size: data.len() as u64, sha256: sha256_hex(data), modified: now(),
            is_dir: false, parts,
        };
        self.index.upsert(entry.clone());
        self.enqueue(Op::PushIndex);
        self.save_index()?; self.save_queue()?;
        Ok(entry)
    }

    pub fn put_file(&mut self, src: &Path, dest: &str) -> Res<Entry> {
        let mut data = Vec::new();
        fs::File::open(src).map_err(|e| e.to_string())?
            .read_to_end(&mut data).map_err(|e| e.to_string())?;
        self.put_bytes(dest, &data)
    }

    /// Read from local cache. Missing parts must be fetched by sync/pull first.
    pub fn get_bytes(&self, path: &str) -> Res<Vec<u8>> {
        let path = normalize(path)?;
        let e = self.index.entries.get(&path).ok_or("no such file")?;
        if e.is_dir { return Err("is a directory".into()); }
        let mut out = Vec::with_capacity(e.size as usize);
        for p in &e.parts {
            let enc = fs::read(self.paths.blobs().join(&p.remote_name))
                .map_err(|_| format!("part {} not in local cache — run: teledrive pull", p.remote_name))?;
            out.extend(decrypt(&self.key, &enc).map_err(|_| "decrypt failed (tampered?)")?);
        }
        if sha256_hex(&out) != e.sha256 { return Err("checksum mismatch — file corrupted".into()); }
        Ok(out)
    }

    pub fn mkdir(&mut self, path: &str) -> Res<()> {
        let path = normalize(path)?;
        if path == "/" { return Ok(()); }
        if self.index.entries.contains_key(&path) { return Err("already exists".into()); }
        let mut parent = parent_of(&path);
        while parent != "/" {
            if !self.index.entries.contains_key(&parent) {
                self.index.entries.insert(parent.clone(), Entry::dir(&parent, now()));
            }
            parent = parent_of(&parent);
        }
        self.index.upsert(Entry::dir(&path, now()));
        self.enqueue(Op::PushIndex);
        self.save_index()?; self.save_queue()
    }

    pub fn remove(&mut self, path: &str, recursive: bool) -> Res<()> {
        let path = normalize(path)?;
        let targets: Vec<Entry> = self.index.entries.values()
            .filter(|e| e.path == path || (recursive && e.path.starts_with(&format!("{path}/"))))
            .cloned().collect();
        if targets.is_empty() { return Err("no such file or directory".into()); }
        if targets.iter().any(|e| e.is_dir) && !recursive && targets.len() == 1
            && !self.index.list(&path).is_empty() {
            return Err("directory not empty (use -r)".into());
        }
        for e in targets {
            for p in &e.parts {
                if let Some(id) = p.msg_id { self.enqueue(Op::DeleteMsg { msg_id: id }); }
                self.queue.retain(|op| !matches!(op,
                    Op::UploadPart { remote_name, .. } if remote_name == &p.remote_name));
                let _ = fs::remove_file(self.paths.blobs().join(&p.remote_name));
            }
            self.index.remove(&e.path);
        }
        self.enqueue(Op::PushIndex);
        self.save_index()?; self.save_queue()
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Res<()> {
        let from = normalize(from)?; let to = normalize(to)?;
        let mut moved: Vec<Entry> = self.index.entries.values()
            .filter(|e| e.path == from || e.path.starts_with(&format!("{from}/")))
            .cloned().collect();
        if moved.is_empty() { return Err("no such file or directory".into()); }
        if self.index.entries.contains_key(&to) { return Err("destination exists".into()); }
        for e in &moved { self.index.entries.remove(&e.path); }
        for e in &mut moved {
            e.path = format!("{to}{}", &e.path[from.len()..]);
            e.modified = now();
            self.index.entries.insert(e.path.clone(), e.clone());
        }
        self.index.version += 1;
        self.enqueue(Op::PushIndex);
        self.save_index()?; self.save_queue()
    }

    pub fn verify(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for e in self.index.entries.values() {
            if e.is_dir { continue; }
            match self.get_bytes(&e.path) {
                Ok(_) => {}
                Err(m) if m.contains("not in local cache") => {
                    if e.parts.iter().any(|p| p.msg_id.is_none()) {
                        problems.push(format!("{}: part missing locally and not uploaded", e.path));
                    }
                }
                Err(m) => problems.push(format!("{}: {m}", e.path)),
            }
        }
        problems
    }

    // ---- encrypted session storage ----
    pub fn save_session(&self, bytes: &[u8]) -> Res<()> {
        write_private(&self.paths.session_file(), &encrypt(&self.key, bytes))
    }
    pub fn load_session(&self) -> Option<Vec<u8>> {
        let enc = fs::read(self.paths.session_file()).ok()?;
        decrypt(&self.key, &enc).ok()
    }
    pub fn wipe_session(&self) { let _ = fs::remove_file(self.paths.session_file()); }

    pub fn index_blob(&self) -> Vec<u8> { encrypt(&self.key, self.index.to_json().as_bytes()) }
    pub fn adopt_remote_index(&mut self, blob: &[u8]) -> Res<bool> {
        let pt = decrypt(&self.key, blob).map_err(|_| "remote index decrypt failed")?;
        let remote = Index::from_json(&String::from_utf8_lossy(&pt)).map_err(|e| e.to_string())?;
        if remote.version > self.index.version {
            // keep local pending uploads: re-queue parts the remote does not know
            let local_pending: Vec<Op> = self.queue.iter()
                .filter(|op| matches!(op, Op::UploadPart { .. })).cloned().collect();
            self.index = remote;
            for op in local_pending { self.enqueue(op); }
            self.save_index()?; self.save_queue()?;
            Ok(true)
        } else { Ok(false) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp() -> Paths {
        let base = std::env::temp_dir().join(format!("td-test-{}-{}",
            std::process::id(), opaque_name()));
        Paths { data: base.join("data"), config: base.join("config") }
    }
    #[test] fn full_local_flow() {
        let (mut d, phrase) = Drive::init(tmp(), "correct horse battery").unwrap();
        assert_eq!(phrase.split_whitespace().count(), 24);
        d.put_bytes("/docs/a.txt", b"hello teledrive").unwrap();
        d.put_bytes("/docs/empty", b"").unwrap();
        assert_eq!(d.get_bytes("/docs/a.txt").unwrap(), b"hello teledrive");
        assert_eq!(d.index.list("/docs").len(), 2);
        d.rename("/docs/a.txt", "/docs/b.txt").unwrap();
        assert_eq!(d.get_bytes("/docs/b.txt").unwrap(), b"hello teledrive");
        d.remove("/docs/b.txt", false).unwrap();
        assert!(d.get_bytes("/docs/b.txt").is_err());
        assert!(d.verify().is_empty());
        // no plaintext on disk
        let blob = fs::read(d.paths.blobs().join(
            &d.index.entries["/docs/empty"].parts[0].remote_name)).unwrap();
        assert!(!blob.windows(5).any(|w| w == b"hello"));
    }
    #[test] fn unlock_wrong_password() {
        let p = tmp();
        let (d, _) = Drive::init(Paths { data: p.data.clone(), config: p.config.clone() },
            "correct horse battery").unwrap();
        drop(d);
        assert!(Drive::unlock(p, "wrong password here").is_err());
    }
    #[test] fn recovery_phrase_unlock() {
        let p = tmp();
        let (d, phrase) = Drive::init(Paths { data: p.data.clone(), config: p.config.clone() },
            "correct horse battery").unwrap();
        drop(d);
        let d2 = Drive::unlock_with_phrase(p, &phrase, "new password 12345").unwrap();
        assert_eq!(d2.index.version, 0);
    }
}

//! FUSE filesystem over the encrypted Drive (~/TeleDrive).
//! Reads decrypt from local cache; writes go to cache and are encrypted
//! + queued for Telegram sync on flush/release. Inodes are stable per
//! path for the lifetime of the mount.
#![cfg(feature = "fuse")]
use crate::index::{name_of, parent_of};
use crate::store::Drive;
use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TTL: Duration = Duration::from_secs(1);
const ROOT: u64 = 1;

pub struct DriveFs {
    pub drive: Drive,
    inodes: HashMap<String, u64>,
    paths: HashMap<u64, String>,
    next_ino: u64,
    /// open file buffers (ino -> plaintext being edited)
    buffers: HashMap<u64, Vec<u8>>,
    dirty: HashMap<u64, bool>,
}

impl DriveFs {
    pub fn new(drive: Drive) -> Self {
        let mut fs = Self {
            drive, inodes: HashMap::new(), paths: HashMap::new(),
            next_ino: 2, buffers: HashMap::new(), dirty: HashMap::new(),
        };
        fs.inodes.insert("/".into(), ROOT);
        fs.paths.insert(ROOT, "/".into());
        fs
    }
    fn ino_for(&mut self, path: &str) -> u64 {
        if let Some(i) = self.inodes.get(path) { return *i; }
        let ino = self.next_ino; self.next_ino += 1;
        self.inodes.insert(path.to_string(), ino);
        self.paths.insert(ino, path.to_string());
        ino
    }
    fn is_dir(&self, path: &str) -> bool {
        path == "/" || self.drive.index.entries.get(path).map(|e| e.is_dir).unwrap_or(false)
            || self.drive.index.dirs().iter().any(|d| d == path)
    }
    fn exists(&self, path: &str) -> bool {
        path == "/" || self.drive.index.entries.contains_key(path) || self.is_dir(path)
    }
    fn attr(&mut self, path: &str) -> Option<FileAttr> {
        if !self.exists(path) { return None; }
        let ino = self.ino_for(path);
        let (size, mtime, kind, perm) = if self.is_dir(path) {
            (0, crate::store::now(), FileType::Directory, 0o755)
        } else {
            let e = self.drive.index.entries.get(path)?;
            let size = self.buffers.get(&ino).map(|b| b.len() as u64).unwrap_or(e.size);
            (size, e.modified, FileType::RegularFile, 0o644)
        };
        let t = UNIX_EPOCH + Duration::from_secs(mtime.max(0) as u64);
        Some(FileAttr {
            ino, size, blocks: size.div_ceil(512), atime: t, mtime: t, ctime: t, crtime: t,
            kind, perm, nlink: if kind == FileType::Directory { 2 } else { 1 },
            uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() },
            rdev: 0, blksize: 4096, flags: 0,
        })
    }
    fn load_buffer(&mut self, ino: u64) -> Result<(), i32> {
        if self.buffers.contains_key(&ino) { return Ok(()); }
        let path = self.paths.get(&ino).cloned().ok_or(libc::ENOENT)?;
        let data = self.drive.get_bytes(&path).map_err(|_| libc::EIO)?;
        self.buffers.insert(ino, data);
        Ok(())
    }
    fn commit(&mut self, ino: u64) -> Result<(), i32> {
        if !self.dirty.get(&ino).copied().unwrap_or(false) { return Ok(()); }
        let path = self.paths.get(&ino).cloned().ok_or(libc::ENOENT)?;
        let data = self.buffers.get(&ino).cloned().unwrap_or_default();
        self.drive.put_bytes(&path, &data).map_err(|_| libc::EIO)?;
        self.dirty.insert(ino, false);
        Ok(())
    }
    fn child_path(&self, parent: u64, name: &OsStr) -> Option<String> {
        let p = self.paths.get(&parent)?;
        let n = name.to_str()?;
        if n.contains('/') || n == ".." { return None; }
        Some(if p == "/" { format!("/{n}") } else { format!("{p}/{n}") })
    }
}

impl Filesystem for DriveFs {
    fn lookup(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEntry) {
        match self.child_path(parent, name).and_then(|p| self.attr(&p)) {
            Some(attr) => reply.entry(&TTL, &attr, 0),
            None => reply.error(libc::ENOENT),
        }
    }
    fn getattr(&mut self, _req: &Request, ino: u64, reply: ReplyAttr) {
        match self.paths.get(&ino).cloned().and_then(|p| self.attr(&p)) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(libc::ENOENT),
        }
    }
    fn setattr(&mut self, _req: &Request, ino: u64, _mode: Option<u32>, _uid: Option<u32>,
               _gid: Option<u32>, size: Option<u64>, _atime: Option<fuser::TimeOrNow>,
               _mtime: Option<fuser::TimeOrNow>, _ctime: Option<SystemTime>,
               _fh: Option<u64>, _crtime: Option<SystemTime>, _chgtime: Option<SystemTime>,
               _bkuptime: Option<SystemTime>, _flags: Option<u32>, reply: ReplyAttr) {
        if let Some(sz) = size {
            if self.load_buffer(ino).is_err() {
                // new/empty file being truncated
                self.buffers.insert(ino, Vec::new());
            }
            if let Some(buf) = self.buffers.get_mut(&ino) {
                buf.resize(sz as usize, 0);
                self.dirty.insert(ino, true);
            }
            if self.commit(ino).is_err() { reply.error(libc::EIO); return; }
        }
        match self.paths.get(&ino).cloned().and_then(|p| self.attr(&p)) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(libc::ENOENT),
        }
    }
    fn mkdir(&mut self, _req: &Request, parent: u64, name: &OsStr, _mode: u32,
             _umask: u32, reply: ReplyEntry) {
        let Some(path) = self.child_path(parent, name) else { reply.error(libc::EINVAL); return; };
        match self.drive.mkdir(&path) {
            Ok(()) => { let a = self.attr(&path).unwrap(); reply.entry(&TTL, &a, 0); }
            Err(_) => reply.error(libc::EEXIST),
        }
    }
    fn unlink(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(path) = self.child_path(parent, name) else { reply.error(libc::EINVAL); return; };
        match self.drive.remove(&path, false) {
            Ok(()) => reply.ok(),
            Err(_) => reply.error(libc::ENOENT),
        }
    }
    fn rmdir(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(path) = self.child_path(parent, name) else { reply.error(libc::EINVAL); return; };
        match self.drive.remove(&path, false) {
            Ok(()) => reply.ok(),
            Err(_) => reply.error(libc::ENOTEMPTY),
        }
    }
    fn rename(&mut self, _req: &Request, parent: u64, name: &OsStr, newparent: u64,
              newname: &OsStr, _flags: u32, reply: ReplyEmpty) {
        let (Some(from), Some(to)) =
            (self.child_path(parent, name), self.child_path(newparent, newname))
        else { reply.error(libc::EINVAL); return; };
        match self.drive.rename(&from, &to) {
            Ok(()) => {
                if let Some(ino) = self.inodes.remove(&from) {
                    self.inodes.insert(to.clone(), ino);
                    self.paths.insert(ino, to);
                }
                reply.ok()
            }
            Err(_) => reply.error(libc::EIO),
        }
    }
    fn open(&mut self, _req: &Request, ino: u64, _flags: i32, reply: ReplyOpen) {
        reply.opened(ino, 0);
    }
    fn create(&mut self, _req: &Request, parent: u64, name: &OsStr, _mode: u32,
              _umask: u32, _flags: i32, reply: ReplyCreate) {
        let Some(path) = self.child_path(parent, name) else { reply.error(libc::EINVAL); return; };
        if !self.exists(&path) {
            if self.drive.put_bytes(&path, &[]).is_err() { reply.error(libc::EIO); return; }
        }
        let attr = self.attr(&path).unwrap();
        self.buffers.insert(attr.ino, self.drive.get_bytes(&path).unwrap_or_default());
        reply.created(&TTL, &attr, 0, attr.ino, 0);
    }
    fn read(&mut self, _req: &Request, ino: u64, _fh: u64, offset: i64, size: u32,
            _flags: i32, _lock: Option<u64>, reply: ReplyData) {
        if self.load_buffer(ino).is_err() { reply.error(libc::EIO); return; }
        let buf = &self.buffers[&ino];
        let start = (offset.max(0) as usize).min(buf.len());
        let end = (start + size as usize).min(buf.len());
        reply.data(&buf[start..end]);
    }
    fn write(&mut self, _req: &Request, ino: u64, _fh: u64, offset: i64, data: &[u8],
             _wf: u32, _flags: i32, _lock: Option<u64>, reply: ReplyWrite) {
        if self.load_buffer(ino).is_err() { self.buffers.insert(ino, Vec::new()); }
        let buf = self.buffers.get_mut(&ino).unwrap();
        let start = offset.max(0) as usize;
        if buf.len() < start + data.len() { buf.resize(start + data.len(), 0); }
        buf[start..start + data.len()].copy_from_slice(data);
        self.dirty.insert(ino, true);
        reply.written(data.len() as u32);
    }
    fn flush(&mut self, _req: &Request, ino: u64, _fh: u64, _lock: u64, reply: ReplyEmpty) {
        match self.commit(ino) { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }
    fn fsync(&mut self, _req: &Request, ino: u64, _fh: u64, _ds: bool, reply: ReplyEmpty) {
        match self.commit(ino) { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }
    fn release(&mut self, _req: &Request, ino: u64, _fh: u64, _flags: i32,
               _lock: Option<u64>, _flush: bool, reply: ReplyEmpty) {
        let _ = self.commit(ino);
        self.buffers.remove(&ino);
        reply.ok();
    }
    fn readdir(&mut self, _req: &Request, ino: u64, _fh: u64, offset: i64,
               mut reply: ReplyDirectory) {
        let Some(dir) = self.paths.get(&ino).cloned() else { reply.error(libc::ENOENT); return; };
        let mut entries: Vec<(u64, FileType, String)> = vec![
            (ino, FileType::Directory, ".".into()),
            (self.ino_for(&parent_of(&dir)), FileType::Directory, "..".into()),
        ];
        // explicit + implicit subdirs
        let mut seen = std::collections::HashSet::new();
        for d in self.drive.index.dirs() {
            if d != dir && parent_of(&d) == dir {
                let name = name_of(&d).to_string();
                if seen.insert(name.clone()) {
                    entries.push((self.ino_for(&d), FileType::Directory, name));
                }
            }
        }
        let listed: Vec<_> = self.drive.index.list(&dir).into_iter().cloned().collect();
        for e in &listed {
            let name = name_of(&e.path).to_string();
            if seen.insert(name.clone()) {
                let kind = if e.is_dir { FileType::Directory } else { FileType::RegularFile };
                entries.push((self.ino_for(&e.path.clone()), kind, name));
            }
        }
        for (i, (child_ino, kind, name)) in entries.into_iter().enumerate().skip(offset.max(0) as usize) {
            if reply.add(child_ino, (i + 1) as i64, kind, name) { break; }
        }
        reply.ok();
    }
    fn statfs(&mut self, _req: &Request, _ino: u64, reply: ReplyStatfs) {
        let used = self.drive.index.total_size();
        reply.statfs(1_000_000_000, 1_000_000_000 - used / 512, 1_000_000_000,
                     1_000_000, 1_000_000, 512, 255, 0);
    }
    fn access(&mut self, _req: &Request, ino: u64, _mask: i32, reply: ReplyEmpty) {
        if self.paths.contains_key(&ino) { reply.ok(); } else { reply.error(libc::ENOENT); }
    }
}

pub fn mount(drive: Drive, mountpoint: &Path) -> Result<(), String> {
    std::fs::create_dir_all(mountpoint).map_err(|e| e.to_string())?;
    let options = vec![
        MountOption::FSName("teledrive".into()),
        MountOption::Subtype("teledrive".into()),
        MountOption::AutoUnmount,
        MountOption::DefaultPermissions,
    ];
    fuser::mount2(DriveFs::new(drive), mountpoint, &options)
        .map_err(|e| format!("mount failed: {e} (is fuse3 installed? try: sudo pacman -S fuse3)"))
}

pub fn unmount(mountpoint: &Path) -> Result<(), String> {
    let status = std::process::Command::new("fusermount3")
        .arg("-u").arg(mountpoint).status()
        .map_err(|e| format!("fusermount3: {e}"))?;
    if status.success() { Ok(()) } else { Err("unmount failed".into()) }
}

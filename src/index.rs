//! Virtual file index (folders are virtual, not Telegram channels).
//! The index itself is stored encrypted; Telegram only sees opaque blobs.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Default)]
pub struct Part {
    pub remote_name: String,
    #[serde(default)]
    pub msg_id: Option<i32>,
    pub size: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct Entry {
    pub path: String,
    #[serde(default)]
    pub remote_name: String,
    pub size: u64,
    pub sha256: String,
    pub modified: i64,
    #[serde(default)]
    pub is_dir: bool,
    #[serde(default)]
    pub parts: Vec<Part>,
}
impl Entry {
    pub fn dir(path: &str, modified: i64) -> Self {
        Self { path: path.into(), remote_name: String::new(), size: 0,
               sha256: String::new(), modified, is_dir: true, parts: vec![] }
    }
    pub fn synced(&self) -> bool { self.is_dir || self.parts.iter().all(|p| p.msg_id.is_some()) }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Index {
    pub entries: BTreeMap<String, Entry>,
    #[serde(default)] pub version: u64,
    #[serde(default)] pub device_id: String,
}
impl Default for Index {
    fn default() -> Self { Self { entries: BTreeMap::new(), version: 0, device_id: String::new() } }
}
impl Index {
    pub fn upsert(&mut self, e: Entry) { self.entries.insert(e.path.clone(), e); self.version += 1; }
    pub fn remove(&mut self, path: &str) -> Option<Entry> {
        let r = self.entries.remove(path); if r.is_some() { self.version += 1; } r
    }
    pub fn list(&self, dir: &str) -> Vec<&Entry> {
        let dir = if dir.is_empty() { "/" } else { dir };
        let p = if dir.ends_with('/') { dir.to_string() } else { format!("{dir}/") };
        self.entries.values()
            .filter(|e| e.path.starts_with(&p) && !e.path[p.len()..].contains('/'))
            .collect()
    }
    pub fn dirs(&self) -> Vec<String> {
        let mut v = vec!["/".to_string()];
        for e in self.entries.values() {
            if e.is_dir && !v.contains(&e.path) { v.push(e.path.clone()); }
            let mut p = e.path.as_str();
            while let Some(i) = p.rfind('/') {
                if i == 0 { break; }
                p = &p[..i];
                if !v.iter().any(|x| x == p) { v.push(p.to_string()); }
            }
        }
        v.sort(); v.dedup(); v
    }
    pub fn to_json(&self) -> String { serde_json::to_string(self).unwrap() }
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> { serde_json::from_str(s) }
    pub fn total_size(&self) -> u64 { self.entries.values().map(|e| e.size).sum() }
}

pub fn normalize(path: &str) -> Result<String, String> {
    if path.contains('\0') { return Err("invalid path".into()); }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => return Err("path traversal is not allowed".into()),
            s => parts.push(s),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}
pub fn parent_of(path: &str) -> String {
    match path.rfind('/') { Some(0) | None => "/".into(), Some(i) => path[..i].into() }
}
pub fn name_of(path: &str) -> &str { path.rsplit('/').next().unwrap_or(path) }

#[cfg(test)]
mod tests {
    use super::*;
    fn file(p: &str) -> Entry {
        Entry { path: p.into(), remote_name: "x.tdv".into(), size: 1, sha256: "h".into(),
                modified: 0, is_dir: false, parts: vec![] }
    }
    #[test] fn list_dir() {
        let mut i = Index::default();
        i.upsert(file("/a.txt")); i.upsert(file("/d/b.txt"));
        assert_eq!(i.list("/").len(), 1); assert_eq!(i.list("/d").len(), 1);
        assert!(i.dirs().contains(&"/d".to_string()));
    }
    #[test] fn normalize_paths() {
        assert_eq!(normalize("a//b/./c").unwrap(), "/a/b/c");
        assert_eq!(normalize("/").unwrap(), "/");
        assert!(normalize("../etc/passwd").is_err());
        assert!(normalize("/a/../../b").is_err());
    }
}

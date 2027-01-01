//! Virtual file index (folders are virtual, not Telegram channels).
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct Entry { pub path: String, pub remote_name: String, pub size: u64, pub sha256: String, pub modified: i64 }
#[derive(Default, Serialize, Deserialize, Debug)]
pub struct Index { pub entries: BTreeMap<String, Entry> }
impl Index {
    pub fn upsert(&mut self, e: Entry) { self.entries.insert(e.path.clone(), e); }
    pub fn remove(&mut self, path: &str) -> Option<Entry> { self.entries.remove(path) }
    pub fn list(&self, dir: &str) -> Vec<&Entry> {
        let p = if dir.ends_with('/') { dir.to_string() } else { format!("{dir}/") };
        self.entries.values().filter(|e| e.path.starts_with(&p) && !e.path[p.len()..].contains('/')).collect()
    }
    pub fn to_json(&self) -> String { serde_json::to_string(self).unwrap() }
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> { serde_json::from_str(s) }
}
#[cfg(test)] mod tests { use super::*;
    #[test] fn list_dir() { let mut i=Index::default();
        i.upsert(Entry{path:"/a.txt".into(),remote_name:"x.tdv".into(),size:1,sha256:"h".into(),modified:0});
        i.upsert(Entry{path:"/d/b.txt".into(),remote_name:"y.tdv".into(),size:1,sha256:"h".into(),modified:0});
        assert_eq!(i.list("/").len(),1); assert_eq!(i.list("/d").len(),1); }
}

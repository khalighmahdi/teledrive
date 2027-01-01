//! Local GUI: tiny HTTP server bound to 127.0.0.1 only, protected by a
//! random per-session token. No external network, no telemetry.
//! Persian/English UI, list/upload/download/delete/mkdir over the Drive.
use crate::index::normalize;
use crate::store::{Drive, Res};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

const PAGE: &str = r##"<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<title>TeleDrive</title><style>
body{font-family:system-ui,sans-serif;background:#0b2e25;color:#f5eeda;margin:0;padding:24px}
h1{color:#d4af37}button{background:#d4af37;border:0;padding:8px 16px;border-radius:8px;cursor:pointer}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #1d4a3a;text-align:right}
a{color:#ffd970}.warn{color:#ffb3a7}
</style></head><body>
<h1>TeleDrive</h1><p>ذخیره‌سازی رمز‌شده روی تلگرام — Created by Mahdi Khaligh</p>
<p class="warn">⚠️ تنها نسخه فایل را اینجا نگه ندارید. / Never keep the only copy here.</p>
<div id="path"></div>
<input type="file" id="file"> <button onclick="upload()">آپلود / Upload</button>
<button onclick="mkdir()">پوشه جدید / New folder</button>
<button onclick="sync()">همگام‌سازی / Sync</button>
<table><thead><tr><th>نام</th><th>حجم</th><th>وضعیت</th><th></th></tr></thead>
<tbody id="rows"></tbody></table>
<script>
const token=new URLSearchParams(location.search).get('token');
let dir='/';
async function api(p,opt){const r=await fetch(p+(p.includes('?')?'&':'?')+'token='+token,opt);return r;}
async function load(){
 const r=await api('/api/list?dir='+encodeURIComponent(dir));const j=await r.json();
 document.getElementById('path').textContent=dir;
 document.getElementById('rows').innerHTML=j.entries.map(e=>`<tr>
  <td>${e.is_dir?`<a href="#" onclick="go('${e.path}')">${e.name}/</a>`:e.name}</td>
  <td>${e.size}</td><td>${e.synced?'✓':'در صف'}</td>
  <td>${e.is_dir?'':`<a href="/api/get?path=${encodeURIComponent(e.path)}&token=${token}">دانلود</a>`}
  <button onclick="del('${e.path}')">حذف</button></td></tr>`).join('');
}
function go(p){dir=p;load();}
async function upload(){const f=document.getElementById('file').files[0];if(!f)return;
 const dest=(dir==='/'?'':dir)+'/'+f.name;
 await api('/api/put?path='+encodeURIComponent(dest),{method:'POST',body:await f.arrayBuffer()});load();}
async function mkdir(){const n=prompt('نام پوشه');if(!n)return;
 await api('/api/mkdir?path='+encodeURIComponent((dir==='/'?'':dir)+'/'+n),{method:'POST'});load();}
async function del(p){if(!confirm(p))return;
 await api('/api/rm?path='+encodeURIComponent(p),{method:'POST'});load();}
async function sync(){const r=await api('/api/sync',{method:'POST'});alert(await r.text());load();}
load();
</script></body></html>"##;

fn param<'a>(query: &'a str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k == key { Some(url_decode(v)) } else { None }
    })
}
fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                out.push(u8::from_str_radix(h, 16).unwrap_or(b'%'));
                i += 3;
            }
            c => { out.push(c); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn serve(drive: Drive, port: u16) -> Res<()> {
    let mut tok = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut tok);
    let token: String = tok.iter().map(|b| format!("{b:02x}")).collect();
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    println!("TeleDrive GUI: http://127.0.0.1:{port}/?token={token}");
    println!("(local only — Ctrl+C to stop)");
    let drive = Arc::new(Mutex::new(drive));
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let drive = drive.clone();
        let token = token.clone();
        std::thread::spawn(move || { handle(&mut s, &drive, &token); });
    }
    Ok(())
}

fn respond(s: &mut std::net::TcpStream, code: u32, ctype: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 {code} OK\r\nContent-Type: {ctype}\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
}

fn handle(s: &mut std::net::TcpStream, drive: &Arc<Mutex<Drive>>, token: &str) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                        for line in head.lines() {
                            if line.to_lowercase().starts_with("content-length:") {
                                content_len = line.split(':').nth(1)
                                    .and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                            }
                        }
                    }
                }
                if let Some(he) = header_end {
                    if buf.len() >= he + content_len { break; }
                }
                if buf.len() > 512 * 1024 * 1024 { break; }
            }
            Err(_) => break,
        }
    }
    let Some(he) = header_end else { return };
    let head = String::from_utf8_lossy(&buf[..he]).into_owned();
    let body = buf[he..].to_vec();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/").to_string();
    let (route, query) = target.split_once('?').unwrap_or((&target, ""));
    if param(query, "token").as_deref() != Some(token) {
        respond(s, 403, "text/plain", b"forbidden");
        return;
    }
    let mut d = drive.lock().unwrap();
    match (method, route) {
        ("GET", "/") => respond(s, 200, "text/html; charset=utf-8", PAGE.as_bytes()),
        ("GET", "/api/list") => {
            let dir = normalize(&param(query, "dir").unwrap_or("/".into()))
                .unwrap_or("/".into());
            let mut entries: Vec<_> = d.index.list(&dir).iter().map(|e| serde_json::json!({
                "name": crate::index::name_of(&e.path), "path": e.path,
                "size": e.size, "is_dir": e.is_dir, "synced": e.synced(),
            })).collect();
            // implicit dirs
            for sub in d.index.dirs() {
                if sub != dir && crate::index::parent_of(&sub) == dir
                    && !entries.iter().any(|e| e["path"] == sub) {
                    entries.push(serde_json::json!({
                        "name": crate::index::name_of(&sub), "path": sub,
                        "size": 0, "is_dir": true, "synced": true,
                    }));
                }
            }
            respond(s, 200, "application/json",
                serde_json::json!({ "entries": entries }).to_string().as_bytes());
        }
        ("GET", "/api/get") => {
            let path = param(query, "path").unwrap_or_default();
            match d.get_bytes(&path) {
                Ok(data) => respond(s, 200, "application/octet-stream", &data),
                Err(e) => respond(s, 404, "text/plain", e.as_bytes()),
            }
        }
        ("POST", "/api/put") => {
            let path = param(query, "path").unwrap_or_default();
            match d.put_bytes(&path, &body) {
                Ok(_) => respond(s, 200, "text/plain", b"ok (queued for sync)"),
                Err(e) => respond(s, 400, "text/plain", e.as_bytes()),
            }
        }
        ("POST", "/api/mkdir") => {
            let path = param(query, "path").unwrap_or_default();
            match d.mkdir(&path) {
                Ok(()) => respond(s, 200, "text/plain", b"ok"),
                Err(e) => respond(s, 400, "text/plain", e.as_bytes()),
            }
        }
        ("POST", "/api/rm") => {
            let path = param(query, "path").unwrap_or_default();
            match d.remove(&path, true) {
                Ok(()) => respond(s, 200, "text/plain", b"ok"),
                Err(e) => respond(s, 400, "text/plain", e.as_bytes()),
            }
        }
        ("POST", "/api/sync") => {
            #[cfg(feature = "telegram")]
            {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let mut log = String::new();
                let r = rt.block_on(crate::telegram::sync(&mut d, &mut |m| {
                    log.push_str(m); log.push('\n');
                }));
                match r {
                    Ok((done, left)) => respond(s, 200, "text/plain",
                        format!("{log}done={done} remaining={left}").as_bytes()),
                    Err(e) => respond(s, 500, "text/plain", e.as_bytes()),
                }
            }
            #[cfg(not(feature = "telegram"))]
            respond(s, 501, "text/plain", b"built without telegram feature");
        }
        _ => respond(s, 404, "text/plain", b"not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn decode() {
        assert_eq!(url_decode("%D8%B3%D9%84%D8%A7%D9%85+a"), "سلام a");
        assert_eq!(param("a=1&token=xy", "token").unwrap(), "xy");
    }
}

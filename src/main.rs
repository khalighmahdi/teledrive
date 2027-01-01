use std::io::{BufRead, Write};
use std::path::PathBuf;
use teledrive::index::{name_of, normalize};
use teledrive::store::{Drive, Paths};

fn prompt(label: &str) -> String {
    print!("{label}");
    std::io::stdout().flush().ok();
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s).ok();
    s.trim().to_string()
}
fn password(label: &str) -> String {
    if let Ok(p) = std::env::var("TELEDRIVE_PASSWORD") { return p; }
    rpassword::prompt_password(label).unwrap_or_default()
}
fn unlock() -> Result<Drive, String> {
    let paths = Paths::discover()?;
    if !Drive::initialized(&paths) {
        return Err("not initialized — run: teledrive init".into());
    }
    Drive::unlock(paths, &password("TeleDrive password: "))
}
fn human(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64; let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 { v /= 1024.0; i += 1; }
    format!("{v:.1} {}", units[i])
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    let arg = |i: usize| args.get(i).cloned();
    match cmd {
        "version" | "--version" | "-V" => println!("teledrive {}", env!("CARGO_PKG_VERSION")),
        "help" | "--help" | "-h" => print!("{}", HELP),
        "init" => {
            let paths = Paths::discover()?;
            let pw = password("Choose a password (min 12 chars): ");
            if std::env::var("TELEDRIVE_PASSWORD").is_err() {
                let pw2 = rpassword::prompt_password("Repeat password: ").unwrap_or_default();
                if pw != pw2 { return Err("passwords do not match".into()); }
            }
            let (_d, phrase) = Drive::init(paths, &pw)?;
            println!("\n✅ TeleDrive initialized (encryption always on).");
            println!("\n🔑 RECOVERY PHRASE — write it down offline, never share it:");
            println!("\n    {phrase}\n");
            println!("Anyone with this phrase owns your files. It is shown only once.");
            println!("\nNext: teledrive login   (Telegram, separate account + 2FA recommended)");
            println!("⚠️ Never keep the only copy of a file in TeleDrive.");
        }
        "recover" => {
            let phrase = prompt("24-word recovery phrase: ");
            let pw = password("New password (min 12 chars): ");
            Drive::unlock_with_phrase(Paths::discover()?, &phrase, &pw)?;
            println!("✅ Vault recovered with new password.");
        }
        "login" => {
            #[cfg(feature = "telegram")]
            {
                let mut d = unlock()?;
                println!("Get api_id/api_hash from https://my.telegram.org/apps");
                println!("Use a SEPARATE Telegram account with 2FA enabled.");
                let api_id: i32 = prompt("api_id: ").parse().map_err(|_| "api_id must be a number")?;
                let api_hash = prompt("api_hash: ");
                let phone = prompt("Phone (international, +98...): ");
                let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
                let name = rt.block_on(teledrive::telegram::Tg::login(
                    &mut d, api_id, api_hash, &phone, |label| {
                        if label.to_lowercase().contains("password") {
                            rpassword::prompt_password(label).unwrap_or_default()
                        } else { prompt(label) }
                    }))?;
                println!("✅ Logged in as {name}. Private storage channel ready.");
                println!("Now: teledrive put <file> /  ·  teledrive mount ~/TeleDrive  ·  teledrive gui");
            }
            #[cfg(not(feature = "telegram"))]
            return Err("built without telegram feature".into());
        }
        "logout" => {
            #[cfg(feature = "telegram")]
            {
                let mut d = unlock()?;
                let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
                rt.block_on(teledrive::telegram::logout(&mut d))?;
                println!("✅ Logged out; local session wiped.");
            }
            #[cfg(not(feature = "telegram"))]
            return Err("built without telegram feature".into());
        }
        "status" => {
            let paths = Paths::discover()?;
            if !Drive::initialized(&paths) {
                println!("TeleDrive: not initialized. Run: teledrive init");
                return Ok(());
            }
            let d = unlock()?;
            let files = d.index.entries.values().filter(|e| !e.is_dir).count();
            let pending = d.index.entries.values()
                .filter(|e| !e.is_dir && !e.synced()).count();
            println!("TeleDrive {} — created by Mahdi Khaligh", env!("CARGO_PKG_VERSION"));
            println!("Files: {files}  Size: {}  Index version: {}",
                     human(d.index.total_size()), d.index.version);
            println!("Pending sync: {} file(s), {} queued op(s)", pending, d.queue.len());
            match &d.config {
                Some(c) if c.channel_packed_hex.is_some() =>
                    println!("Telegram: configured (private channel)"),
                _ => println!("Telegram: not logged in — run: teledrive login"),
            }
            println!("Data: {}", d.paths.data.display());
            println!("⚠️ Never keep the only copy of a file here.");
        }
        "ls" => {
            let d = unlock()?;
            let dir = normalize(&arg(2).unwrap_or("/".into()))?;
            let mut shown = std::collections::HashSet::new();
            for sub in d.index.dirs() {
                if sub != dir && teledrive::index::parent_of(&sub) == dir {
                    println!("📁 {}/", name_of(&sub));
                    shown.insert(sub);
                }
            }
            for e in d.index.list(&dir) {
                if shown.contains(&e.path) { continue; }
                if e.is_dir { println!("📁 {}/", name_of(&e.path)); }
                else {
                    println!("📄 {:<40} {:>10}  {}",
                        name_of(&e.path), human(e.size),
                        if e.synced() { "✓ synced" } else { "⏳ pending" });
                }
            }
        }
        "put" => {
            let src = arg(2).ok_or("usage: teledrive put <local-file> [dest]")?;
            let dest = arg(3).unwrap_or_else(|| {
                format!("/{}", PathBuf::from(&src).file_name()
                    .map(|s| s.to_string_lossy().into_owned()).unwrap_or("file".into()))
            });
            let dest = if dest.ends_with('/') {
                format!("{dest}{}", PathBuf::from(&src).file_name()
                    .map(|s| s.to_string_lossy().into_owned()).unwrap_or_default())
            } else { dest };
            let mut d = unlock()?;
            let e = d.put_file(&PathBuf::from(&src), &dest)?;
            println!("✅ {} ({}) encrypted & queued. Run: teledrive sync",
                     e.path, human(e.size));
        }
        "get" => {
            let path = arg(2).ok_or("usage: teledrive get <path> [local-dest]")?;
            let d = unlock()?;
            let data = d.get_bytes(&path)?;
            let norm = normalize(&path)?;
            let dest = arg(3).unwrap_or_else(|| name_of(&norm).to_string());
            std::fs::write(&dest, &data).map_err(|e| e.to_string())?;
            println!("✅ {path} -> {dest} ({})", human(data.len() as u64));
        }
        "mkdir" => {
            let mut d = unlock()?;
            d.mkdir(&arg(2).ok_or("usage: teledrive mkdir <path>")?)?;
            println!("✅ created");
        }
        "rm" => {
            let recursive = args.iter().any(|a| a == "-r" || a == "--recursive");
            let path = args.iter().skip(2).find(|a| !a.starts_with('-'))
                .ok_or("usage: teledrive rm [-r] <path>")?.clone();
            let mut d = unlock()?;
            d.remove(&path, recursive)?;
            println!("✅ removed {path} (remote deletion queued)");
        }
        "mv" => {
            let mut d = unlock()?;
            d.rename(&arg(2).ok_or("usage: teledrive mv <from> <to>")?,
                     &arg(3).ok_or("usage: teledrive mv <from> <to>")?)?;
            println!("✅ moved");
        }
        "sync" => {
            #[cfg(feature = "telegram")]
            {
                let mut d = unlock()?;
                let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
                let (done, left) = rt.block_on(teledrive::telegram::sync(
                    &mut d, &mut |m| println!("  {m}")))?;
                println!("✅ sync done: {done} op(s), {left} remaining");
            }
            #[cfg(not(feature = "telegram"))]
            return Err("built without telegram feature".into());
        }
        "pull" => {
            #[cfg(feature = "telegram")]
            {
                let mut d = unlock()?;
                let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
                let n = rt.block_on(teledrive::telegram::pull(
                    &mut d, &mut |m| println!("  {m}")))?;
                println!("✅ pulled {n} part(s)");
            }
            #[cfg(not(feature = "telegram"))]
            return Err("built without telegram feature".into());
        }
        "mount" => {
            #[cfg(feature = "fuse")]
            {
                let home = std::env::var("HOME").unwrap_or_default();
                let mp = arg(2).unwrap_or_else(|| format!("{home}/TeleDrive"));
                let d = unlock()?;
                println!("Mounting TeleDrive at {mp} — Ctrl+C / teledrive unmount {mp} to stop");
                teledrive::fusefs::mount(d, &PathBuf::from(&mp))?;
                println!("Unmounted. Run teledrive sync to upload queued changes.");
            }
            #[cfg(not(feature = "fuse"))]
            return Err("built without fuse feature".into());
        }
        "unmount" => {
            #[cfg(feature = "fuse")]
            {
                let home = std::env::var("HOME").unwrap_or_default();
                let mp = arg(2).unwrap_or_else(|| format!("{home}/TeleDrive"));
                teledrive::fusefs::unmount(&PathBuf::from(&mp))?;
                println!("✅ unmounted {mp}");
            }
            #[cfg(not(feature = "fuse"))]
            return Err("built without fuse feature".into());
        }
        "gui" => {
            let port: u16 = arg(2).and_then(|s| s.parse().ok()).unwrap_or(8765);
            let d = unlock()?;
            teledrive::gui::serve(d, port)?;
        }
        "verify" => {
            let d = unlock()?;
            let problems = d.verify();
            if problems.is_empty() { println!("✅ all local files verified (AEAD + SHA-256)"); }
            else {
                for p in &problems { println!("❌ {p}"); }
                return Err(format!("{} problem(s) found", problems.len()));
            }
        }
        "doctor" => {
            println!("TeleDrive doctor");
            let paths = Paths::discover()?;
            println!("  data dir: {} ({})", paths.data.display(),
                     if paths.data.exists() { "exists" } else { "missing" });
            println!("  initialized: {}", Drive::initialized(&paths));
            println!("  fuse3 helper: {}", which("fusermount3"));
            println!("  telegram feature: {}", cfg!(feature = "telegram"));
            println!("  fuse feature: {}", cfg!(feature = "fuse"));
            println!("  version: {}", env!("CARGO_PKG_VERSION"));
        }
        other => return Err(format!("unknown command '{other}'\n\n{HELP}")),
    }
    Ok(())
}

fn which(prog: &str) -> &'static str {
    let ok = std::env::var("PATH").unwrap_or_default().split(':')
        .any(|d| PathBuf::from(d).join(prog).exists());
    if ok { "found" } else { "NOT found (sudo pacman -S fuse3)" }
}

const HELP: &str = "\
TeleDrive — security-first personal storage on Telegram
Created by Mahdi Khaligh

Usage: teledrive <command>

  init                 Create encrypted vault (shows 24-word recovery phrase)
  recover              Recover vault with recovery phrase + new password
  login                Log in to Telegram, create private storage channel
  logout               Sign out and wipe local session
  status               Files, size, pending sync
  ls [dir]             List files
  put <file> [dest]    Encrypt + queue a file for upload
  get <path> [dest]    Decrypt a file from local cache
  mkdir <path>         Create folder
  rm [-r] <path>       Remove file/folder (remote deletion queued)
  mv <from> <to>       Rename/move
  sync                 Upload queued parts + index to Telegram (FloodWait-safe)
  pull                 Download missing parts + newer index from Telegram
  mount [dir]          Mount as FUSE filesystem (default ~/TeleDrive)
  unmount [dir]        Unmount
  gui [port]           Local web GUI on 127.0.0.1 (default 8765)
  verify               Verify local files (AEAD + SHA-256)
  doctor               Environment checks
  version              Print version

⚠️ Never keep the only copy of a file in TeleDrive.
   Use a separate Telegram account with 2FA.
";

fn main() {
    if let Err(e) = run() {
        eprintln!("❌ {e}");
        std::process::exit(1);
    }
}

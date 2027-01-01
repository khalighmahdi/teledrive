fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("version") | Some("--version") => println!("teledrive {}", env!("CARGO_PKG_VERSION")),
        Some("status") => println!("TeleDrive: not connected yet (MVP foundation). Never keep the only copy of a file here."),
        _ => println!("TeleDrive — security-first personal storage on Telegram\nCreated by Mahdi Khaligh\n\nUsage: teledrive <status|version>\nComing in MVP: init | mount | sync | logout"),
    }
}

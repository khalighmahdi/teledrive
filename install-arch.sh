#!/usr/bin/env bash
# TeleDrive Arch installer — Created by Mahdi Khaligh
set -euo pipefail
echo "Installing dependencies (rust, fuse3)..."
sudo pacman -S --needed rust fuse3 pkgconf
echo "Building TeleDrive (release)..."
cargo build --release --locked
sudo install -Dm755 target/release/teledrive /usr/bin/teledrive
sudo install -Dm644 packaging/desktop/teledrive.desktop /usr/share/applications/teledrive.desktop
mkdir -p ~/.config/systemd/user
cp packaging/systemd/teledrive-sync.{service,timer} ~/.config/systemd/user/
echo
echo "✅ Installed. Next:"
echo "  teledrive init"
echo "  teledrive login"
echo "  teledrive mount ~/TeleDrive"
echo "  systemctl --user enable --now teledrive-sync.timer   # optional auto-sync"

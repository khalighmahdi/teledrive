# TeleDrive

Security-first personal storage on Telegram — Linux/Arch first.
Created by **Mahdi Khaligh**.

Files are encrypted on your device (chunked XChaCha20-Poly1305 AEAD)
before upload to a private Telegram channel you own. No middleman
server, no telemetry. Telegram only sees encrypted blobs with random
names; real filenames live in your encrypted index.

> ⚠️ Never keep the only copy of a file here. Telegram limits and
> account restrictions are real risks. Use a **separate Telegram
> account with 2FA** for TeleDrive.

## Features (v1.0)

- **Encryption always on** — cannot be disabled for uploads.
  256-bit master key, Argon2id password wrapping (min 12 chars),
  24-word BIP39 recovery phrase, ML-KEM-768 (FIPS 203) hybrid key
  exchange for future device sharing.
- **Telegram MTProto** (grammers, official API): phone login + 2FA,
  private storage channel auto-created, session stored **encrypted**
  with your master key (never plaintext), FloodWait respected with
  backoff, optional upload cap.
- **Sync**: offline queue — put/rm/mv work offline, `teledrive sync`
  uploads parts + encrypted index; `teledrive pull` fetches missing
  parts and newer index (multi-device, version-checked).
- **Large files** split into <1.9 GB parts automatically.
- **FUSE mount**: `teledrive mount ~/TeleDrive` — read/write as a
  normal folder; writes encrypt + queue for sync on close.
- **GUI**: `teledrive gui` — local web UI on 127.0.0.1 only,
  random session token, Persian/English.
- **CLI**: init / recover / login / logout / status / ls / put / get /
  mkdir / rm / mv / sync / pull / mount / unmount / gui / verify / doctor.
- **Arch package**: PKGBUILD + `install-arch.sh` + systemd user timer
  for auto-sync every 15 minutes.

## Install (Arch)

```bash
git clone https://github.com/khalighmahdi/teledrive
cd teledrive
./install-arch.sh
```

Or manually:

```bash
sudo pacman -S --needed rust fuse3 pkgconf
cargo build --release --locked
sudo install -Dm755 target/release/teledrive /usr/bin/teledrive
```

## First run

```bash
teledrive init        # choose password, WRITE DOWN the 24-word phrase offline
teledrive login       # api_id/api_hash from https://my.telegram.org/apps
                      # separate account + 2FA strongly recommended
teledrive put ~/file.pdf /docs/
teledrive sync
teledrive mount ~/TeleDrive
teledrive gui         # http://127.0.0.1:8765 (token printed)
systemctl --user enable --now teledrive-sync.timer   # optional
```

## Security principles

- Encryption mandatory; AEAD tamper detection + SHA-256 verify.
- Index, queue and Telegram session encrypted at rest; files 0600,
  directories 0700, atomic writes.
- No server, no telemetry, no silent auto-update.
- Independent codebase; inspired by the concept, no copied code.
- Known limits: see `docs/SECURITY-fa.md`. The Telegram session is
  effectively an account key — protect your device and password.

## Development

```bash
cargo test                      # full (needs fuse3 dev libs)
cargo test --no-default-features --features telegram
```

License: MIT. Creator: **Mahdi Khaligh**.

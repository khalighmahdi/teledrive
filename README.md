# TeleDrive

Security-first personal storage on Telegram — Linux/Arch first, Windows later.
Created by **Mahdi Khaligh**.

Files are encrypted on your device (chunked XChaCha20-Poly1305 AEAD) before
upload to a private Telegram channel you own. No middleman server, no telemetry.
Telegram only sees encrypted blobs with random names.

> ⚠️ Never keep the only copy of a file here. Telegram limits and account
> restrictions are real risks. Use a separate Telegram account with 2FA.

## Status
MVP foundation: encryption core, key wrapping (Argon2id), virtual index, CLI skeleton.
Next: Telegram MTProto layer, FUSE mount (`~/TeleDrive`), Arch package.

## Build (Arch)
```bash
sudo pacman -S rust fuse3
cargo build --release
cargo test
```
Or with the PKGBUILD in `packaging/arch/`.

## Security principles
- Encryption always on, cannot be disabled for new uploads
- Session stored in Secret Service (libsecret), never plaintext
- Signed releases with checksums; no silent auto-update
- Independent codebase; inspired by the concept, no copied code

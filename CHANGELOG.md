# Changelog
## 1.0.0 — 2027-01-02
Created by Mahdi Khaligh.
- Telegram MTProto layer (grammers): login + 2FA, private storage
  channel, encrypted session at rest, FloodWait backoff, upload cap.
- Sync engine: offline queue, encrypted index sync, multi-device pull,
  large-file splitting (<1.9GB parts).
- FUSE filesystem (read/write, mkdir/rm/mv, write-back encrypt+queue).
- Local GUI on 127.0.0.1 with session token (fa/en).
- Full CLI: init/recover/login/logout/status/ls/put/get/mkdir/rm/mv/
  sync/pull/mount/unmount/gui/verify/doctor.
- Arch: PKGBUILD, install-arch.sh, systemd user sync timer, desktop file.
- Security docs (fa), README fa/en. 18 tests.
## 0.1.0 — 2027-01-01
- Encryption core: chunked XChaCha20-Poly1305, Argon2id vault,
  BIP39 24-word recovery, ML-KEM-768 hybrid.

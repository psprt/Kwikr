# Kwikr

**Kwikr** is a proxy-proof, zero-barrier, end-to-end encrypted cross-platform workspace powered by **KTP/1** — uniting file/folder transfer, virtual shared folders (LAN Drive), WebDAV/S3 cloud mount, client-side WebSSH + SFTP (with private key auth & live broadcast), VNC remote desktop + optional desktop companion, screen sharing, voice intercom, ephemeral dead-drops, live Markdown+LaTeX notes, a collaborative vector whiteboard, privacy media/PDF tools, LAN TCP probes, cross-device Handoff, and an encrypted local vault.

## Highlights

- **Core Transfer & Collaboration (`KTP/1`)**: Auto LAN + 6-digit Personal Space + QR scanner (`BarcodeDetector` + local `jsQR`), Happy-Eyeballs WebRTC + TLS 443 E2EE relay, folder ZIP builder, breakpoint resume (`ktp-resume`), `Ctrl/Cmd+V` clipboard text/image drop, ephemeral dead-drops (`#d=XXXXXX`), virtual shared folder (LAN Drive), Screen Share Pro (`1080p`/`720p`/`540p`, rotate, PiP, camera flip, pointer), encrypted Voice Intercom, and live vector whiteboard.
- **WebSSH + SFTP v3**: Client-side SSH2 (`ecdh-sha2-nistp256`, `aes256-gcm@openssh.com` / `aes256-ctr` / `aes128-ctr` + `hmac-sha2-256`) supporting **password**, **keyboard-interactive**, and **private key auth** (PKCS#8 Ed25519 / ECDSA P-256 / RSA & unencrypted OpenSSH Ed25519), **live encrypted terminal broadcast** (read-only or collaborative), and built-in SFTP v3 browser.
- **Encrypted Host & Key Vault**: `PBKDF2-SHA-256` (150k iters) + `AES-256-GCM` local vault with cross-device encrypted `.enc.json` export/import.
- **VNC Remote Desktop + Optional Desktop Companion**: Pure-JS RFB 3.3/3.7/3.8 client with DES auth + single-file zero-dependency Python companion (`companion/kwikr-companion.py`).
- **WebDAV / S3 Cloud Mount**: Direct or `/api/proxy` CORS pass-through with pure WebCrypto AWS SigV4.
- **E2EE Markdown + LaTeX Notes & Handoff**: Live collaborative notes with proper mathematical italic typography, stacked fractions, radicals, and `.md`/`.html` export; 1-click cross-device Handoff for links, video timestamps, and PDF pages.
- **Privacy Media & PDF Toolkit (100% Local)**: Image compression/conversion + EXIF scrubbing (with JPEG `APP1` detector), pure-JS images-to-PDF merger, and pure-JS PDF page splitter.
- **LAN Service Dashboard & TCP Probe**: `/api/probe` health & RTT monitor for homelab services.

## Run Locally (Zero Dependencies)

```bash
node server/kwikr-server.mjs --port 8787
# Optional single-file desktop companion (VNC over WebSocket)
python3 companion/kwikr-companion.py --port 5908
```

## License

Licensed under **GPL-3.0** — see [LICENSE](./LICENSE). Third-party notices: [THIRD-PARTY.md](./THIRD-PARTY.md). Protocol spec: [PROTOCOL.md](./PROTOCOL.md).

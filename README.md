# Kwikr

**Kwikr** is a proxy-proof, zero-barrier, end-to-end encrypted cross-platform workspace powered by **KTP/1** — combining file/folder transfer, virtual shared folders (LAN Drive), WebDAV/S3 cloud mount, client-side WebSSH + SFTP, VNC remote desktop, screen sharing, voice intercom, ephemeral dead-drops, and a collaborative vector whiteboard in a single zero-CDN web app.

## Highlights

### Core Transfer & Collaboration (`KTP/1`)
- **Proxy-Immune Discovery**: Auto LAN discovery when exit IPs match, plus **6-digit pairing code / local SVG QR / in-app QR scanner (`BarcodeDetector` + local `jsQR`) / saved Personal Space (`#s=XXXXXX`)**.
- **KTP/1 Hybrid Dual-Transport**: Races Direct WebRTC DataChannel (3.5s) against TLS WebSocket E2EE Binary Relay (`wss://:443`).
- **Mandatory E2EE**: Ephemeral ECDH P-256 + HKDF-SHA-256 + AES-256-GCM per chunk, video/audio frame, drive request, and whiteboard stroke, plus 4-char SAS code & streaming SHA-256 verification.
- **Folder ZIP & Breakpoint Resume**: Drag-and-drop entire folders (standards-compliant zero-dependency ZIP with UTF-8 filenames & CRC-32) and automatic chunk-level breakpoint resume (`ktp-resume`).
- **Clipboard Instant Drop**: Press `Ctrl/Cmd+V` to push text or screenshots straight to an online peer.
- **Ephemeral Dead-Drop (`#d=XXXXXX`)**: Generate a 6-digit pickup code / QR for one-time burn-after-download transfers to unpaired devices.
- **Virtual Shared Folder (LAN Drive)**: Share any local directory (`File System Access API` or directory picker fallback) over E2EE — peers browse directory trees, preview media/text/PDF inline, and download on demand.
- **Cross-Platform Screen Sharing Pro (`KTP/1 Media`)**: Hybrid WebRTC `MediaStream` + `FRAME_VIDEO (0x02)` E2EE relay fallback, quality presets (`1080p` / `720p` / `540p`), viewer rotation (`0°/90°/180°/270°`), PiP, camera flip, and encrypted laser pointer. *(On iOS Safari, viewing desktop screens works natively and live Camera / Desk Cast is provided in-browser.)*
- **Encrypted Voice / Intercom**: Hybrid WebRTC Audio + `FRAME_AUDIO (0x03)` E2EE relay fallback.
- **Collaborative Vector Whiteboard**: High-DPI canvas with pen, highlighter, shapes, eraser, grid/dot paper, real-time E2EE peer sync, and crisp PNG / SVG export.

### Built-In Remote & Cloud Workspace
- **Online WebSSH Terminal + SFTP v3**: Pure WebCrypto SSH2 (`ecdh-sha2-nistp256`, `aes256-gcm@openssh.com`, `aes256-ctr` / `aes128-ctr` + `hmac-sha2-256`) + vendored `xterm.js` + built-in SFTP browser. Credentials and encryption never leave the browser.
- **Web Remote Desktop · VNC (RFB 3.3 / 3.7 / 3.8)**: Pure-JS client with standard DES VNC Authentication, `Raw` / `CopyRect` / `RRE` / `Hextile` / `DesktopSize`, X11 KeySym keyboard, pointer/wheel, `Ctrl+Alt+Del`, and clipboard sync.
- **WebDAV / S3 Cloud Mount**: Browse, upload, mkdir, delete, and forward files directly from WebDAV (NAS / Alist / Nextcloud) or S3-compatible storage (R2 / MinIO / B2 / OSS via pure WebCrypto AWS SigV4) to any Kwikr peer.

### Gateway Model (Edge vs Local)
- **Cloudflare Pages (`https://kwikr.pages.dev`)**: Public-host `/tcp` (`cloudflare:sockets`, SSRF-hardened — blocks loopback/private/metadata IPs & ports 25/445) and `/api/proxy` (CORS pass-through for public WebDAV/S3).
- **Local Node.js Server (`node server/kwikr-server.mjs --port 8787`)**: Zero-dependency LAN server providing `/ws`, `/tcp`, and `/api/proxy` for **LAN / localhost** SSH, VNC, and NAS endpoints.

## Run Locally (Zero Dependencies)

```bash
node server/kwikr-server.mjs --port 8787
```

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](./LICENSE).
Third-party notices: [THIRD-PARTY.md](./THIRD-PARTY.md).
Protocol specification: [PROTOCOL.md](./PROTOCOL.md).

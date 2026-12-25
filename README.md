# Kwikr

**Kwikr** is a focused, proxy-proof, end-to-end encrypted cross-platform transfer & remote workspace powered by **KTP/1** — organized into 5 crisp core tabs: **Transfer · LAN Drive · Cloud · SSH · VNC**.

## Core Capabilities

- **Transfer (`互传`)**: Auto LAN discovery + 6-digit Personal Space + in-app QR scanner (`BarcodeDetector` + local `jsQR`), global full-page drag-and-drop overlay, **broadcast send to all online peers**, **batch download received files as ZIP**, folder ZIP transfer, chunk-level breakpoint resume (`ktp-resume`), `Ctrl/Cmd+V` clipboard text/image drop, ephemeral dead-drops (`#d=XXXXXX`), cross-device **Handoff**, Screen Share Pro (`1080p`/`720p`/`540p`, rotate, PiP, camera flip, laser pointer), encrypted **Voice Intercom**, pinned/aliased devices, and optional Web Audio completion chime.
- **LAN Drive (`共享盘`)**: Zero-config virtual shared folder (`File System Access API` or directory fallback) — browse trees, preview inline, and download on demand over E2EE.
- **Cloud Mount (`云盘`)**: WebDAV & S3-compatible (pure WebCrypto AWS SigV4) browser with 1-click forward to any online Kwikr peer.
- **WebSSH + SFTP v3 (`SSH`)**: Pure WebCrypto SSH2 (`ecdh-sha2-nistp256`, `aes256-gcm@openssh.com` / CTR + HMAC) supporting password, `keyboard-interactive`, and **private key auth** (PKCS#8 Ed25519 / ECDSA P-256 / RSA & unencrypted OpenSSH Ed25519), local bookmarks, live encrypted **terminal broadcast**, clear/copy/reconnect controls, and built-in SFTP v3 browser.
- **VNC Remote Desktop (`VNC`)**: Pure-JS RFB 3.3/3.7/3.8 client with DES auth, Raw/CopyRect/RRE/Hextile/DesktopSize, plus optional single-file zero-dependency Python companion (`companion/kwikr-companion.py`).

## Run Locally (Zero Dependencies)

```bash
node server/kwikr-server.mjs --port 8787
python3 companion/kwikr-companion.py --port 5908  # optional desktop companion
```

## License

Licensed under **GPL-3.0** — see [LICENSE](./LICENSE). Third-party notices: [THIRD-PARTY.md](./THIRD-PARTY.md). Protocol spec: [PROTOCOL.md](./PROTOCOL.md).

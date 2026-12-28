# Kwikr

**Kwikr** is a focused, proxy-proof, end-to-end encrypted cross-platform transfer, remote assistance & workspace powered by **KTP/1** — organized into 5 clean tabs: **Transfer · LAN Drive · Cloud · SSH · Assist**.

- **Live App**: [https://kwikr.pages.dev/](https://kwikr.pages.dev/)
- **Source Repo**: [https://github.com/psprt/Kwikr](https://github.com/psprt/Kwikr)

## Core Capabilities

- **Transfer (`互传`)**: Auto LAN discovery + 6-digit Personal Space + in-app QR scanner (`BarcodeDetector` + local `jsQR`), global drag-and-drop overlay, **broadcast send to all online peers**, **batch ZIP download**, folder ZIP transfer, chunk-level breakpoint resume (`ktp-resume`), `Ctrl/Cmd + V` clipboard text/image drop, **reply-quoted encrypted text messages** with reliable copy fallback, ephemeral dead-drops (`#d=XXXXXX`), cross-device **Handoff**, clean **Screen Cast** (`Native`/`1080p`/`720p`/`Eco` live quality switching, `detail` contentHint, true 90° rotation with swapped bounds, zoom `+/−`, Safari/Relay PiP), encrypted **Voice & Video Calls** (floating draggable PiP over screen share, collapsible video panel, **PiP / Side-by-Side / Top-Bottom** layouts, Fit/Cover & stream swap, optional **audio denoise**, **video denoise** & **blur-only virtual background** all off by default, **remote mic/camera control**, busy guards), pinned/aliased devices, and Web Audio **call ringtones & alert chimes** (silent on mid-call reconnects).
- **LAN Drive (`共享盘`)**: Zero-config virtual shared folder (`File System Access API` or directory fallback) — browse trees, preview inline, and download on demand over E2EE.
- **Cloud Mount (`云盘`)**: WebDAV & S3-compatible (pure WebCrypto AWS SigV4) browser with 1-click forward to any online Kwikr peer.
- **WebSSH + SFTP v3 (`SSH`)**: Pure WebCrypto SSH2 (`ecdh-sha2-nistp256`, `aes256-gcm@openssh.com` / CTR + HMAC) supporting password, `keyboard-interactive`, and **private key auth** (PKCS#8 Ed25519 / ECDSA P-256 / RSA & OpenSSH Ed25519), local bookmarks, live encrypted terminal broadcast, built-in **TCP banner probe**, clear/copy/reconnect controls, and SFTP v3 browser.
- **Remote Assist (`远程协助`)**: Unified two-track assistance — **Live Web Assist** (exclusive owner of **smooth quadratic-Bézier continuous laser pointer trails**, iPad touch-safe pointer capture, floating **Document PiP Laser HUD**, optional **OS-level laser overlay** via companion `/laser`, and encrypted voice toggle) and **VNC (RFB 3.3/3.7/3.8)** with single-file zero-dependency Python companion (`companion/kwikr-companion.py`) including built-in LAN `/tcp` WebSocket bridge.
- **Polished Cross-Platform UX**: Complete `中文 / EN` parity, accurate iPadOS Safari detection, flat inline SVG lock icons & unified SVG `<select>` arrows across ChromeOS/iPadOS/macOS, per-tab instance IDs & in-place peer-card reconciliation (zero flashing/jumping), busy guards & bulletproof end-of-session sync (plaintext stop/reject, throttled NACKs, queued stops, track-ended & 18s watchdog cutoff), network-first HTML Service Worker (`kwikr-shell-v17`), WAN/proxy resilience (WebRTC `getStats()` + `requestVideoFrameCallback`, concurrent call+share QoS, independent audio/video/file decrypt lanes), and responsive mobile/tablet layout.

## Run Locally (Zero Dependencies)

```bash
node server/kwikr-server.mjs --port 8787
python3 companion/kwikr-companion.py --port 5908  # optional desktop companion
```

## License

Licensed under **GPL-3.0** — see [LICENSE](./LICENSE). Third-party notices: [THIRD-PARTY.md](./THIRD-PARTY.md). Protocol spec: [PROTOCOL.md](./PROTOCOL.md).

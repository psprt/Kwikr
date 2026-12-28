# Kwikr

**Kwikr** is a focused, proxy-proof, end-to-end encrypted cross-platform transfer, remote assistance & workspace powered by **KTP/1** — organized into 5 clean tabs: **Transfer · LAN Drive · Cloud · SSH · Assist**.

- **Live App**: [https://kwikr.pages.dev/](https://kwikr.pages.dev/)
- **Source Repo**: [https://github.com/psprt/Kwikr](https://github.com/psprt/Kwikr)

## Core Capabilities

- **Transfer (`互传`)**: Auto LAN discovery + 6-digit Personal Space + in-app QR scanner (`BarcodeDetector` + local `jsQR`), global drag-and-drop overlay, **broadcast send to all online peers**, **batch ZIP download**, folder ZIP transfer, chunk-level breakpoint resume (`ktp-resume`), `Ctrl/Cmd + V` clipboard text/image drop, ephemeral dead-drops (`#d=XXXXXX`), cross-device **Handoff**, Screen Share Pro (`Native`/`1080p`/`720p`/`Eco` live quality switching on both presenter & viewer, `detail` contentHint, rotate, PiP, camera flip, **real-time glowing laser pointer trails**, floating **Document PiP Laser HUD**, optional **OS-level laser overlay** via companion `/laser`), encrypted **Voice & Video Calls** (mid-call camera toggle, local **audio denoise**, motion-adaptive **video denoise**, offline **virtual background** with blur/presets & YCbCr calibration, **remote mic/camera control**), pinned/aliased devices, and Web Audio **call ringtones & alert chimes** (silent on mid-call reconnects).
- **LAN Drive (`共享盘`)**: Zero-config virtual shared folder (`File System Access API` or directory fallback) — browse trees, preview inline, and download on demand over E2EE.
- **Cloud Mount (`云盘`)**: WebDAV & S3-compatible (pure WebCrypto AWS SigV4) browser with 1-click forward to any online Kwikr peer.
- **WebSSH + SFTP v3 (`SSH`)**: Pure WebCrypto SSH2 (`ecdh-sha2-nistp256`, `aes256-gcm@openssh.com` / CTR + HMAC) supporting password, `keyboard-interactive`, and **private key auth** (PKCS#8 Ed25519 / ECDSA P-256 / RSA & OpenSSH Ed25519), local bookmarks, live encrypted terminal broadcast, built-in **TCP banner probe**, clear/copy/reconnect controls, and SFTP v3 browser.
- **Remote Assist (`远程协助`)**: Unified two-track assistance — **Live Web Assist** (screen share + drag laser trail + encrypted voice toggle) and **VNC (RFB 3.3/3.7/3.8)** with single-file zero-dependency Python companion (`companion/kwikr-companion.py`) including built-in LAN `/tcp` WebSocket bridge.
- **Polished Cross-Platform UX**: Complete `中文 / EN` parity, accurate iPadOS Safari detection, per-tab instance IDs (zero multi-tab kick loops), platform-adaptive spaced shortcuts (`Ctrl + D` / `Cmd + D`), live network diagnostics via status indicator dot, network-first HTML Service Worker (`kwikr-shell-v16`), WAN/proxy voice & screen-share resilience (WebRTC `getStats()` + `requestVideoFrameCallback` stall detection so direct P2P screen share stays P2P, independent audio/video/file decrypt lanes, voice-over-video QoS, symmetric relay fallback, polite P2P glare handling, `createImageBitmap` frame rendering), and responsive mobile 5-tab layout.

## Run Locally (Zero Dependencies)

```bash
node server/kwikr-server.mjs --port 8787
python3 companion/kwikr-companion.py --port 5908  # optional desktop companion
```

## License

Licensed under **GPL-3.0** — see [LICENSE](./LICENSE). Third-party notices: [THIRD-PARTY.md](./THIRD-PARTY.md). Protocol spec: [PROTOCOL.md](./PROTOCOL.md).

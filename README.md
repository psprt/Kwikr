# Kwikr

**Kwikr** is a focused, proxy-proof, end-to-end encrypted cross-platform transfer, multi-party call, remote assistance & workspace powered by **KTP/1 v4.0** (`v4.4.1`, `kwikr-shell-v32`) — organized into 5 clean tabs: **Transfer · LAN Drive · Cloud · SSH · Assist**.

- **Live App**: [https://kwikr.pages.dev/](https://kwikr.pages.dev/)
- **Source Repo**: [https://github.com/psprt/Kwikr](https://github.com/psprt/Kwikr)

## Core Capabilities

- **Transfer (`互传`)**: Auto LAN discovery + 6-digit Personal Space + in-app QR scanner (`BarcodeDetector` + local `jsQR`), global drag-and-drop overlay, **broadcast send to all online peers**, **transfer history & 1-click resend**, **batch ZIP download**, folder ZIP transfer, chunk-level breakpoint resume (`ktp-resume`), `Ctrl/Cmd + V` clipboard text/image drop, **burn-after-read encrypted clipboard (`5 分钟后自动销毁`)**, **reply-quoted encrypted text messages**, ephemeral dead-drops (`#d=XXXXXX`), cross-device **Handoff (`接力`)**, pinned/aliased devices, and clean flat inline SVG iconography.
- **Screen Cast & Multi-Party Calls**: Clean **Screen Cast** (`Native`/`1080p`/`720p`/`Eco` live quality switching, `detail` contentHint, true 90° auto-orientation & manual rotate, zoom `+/−`, Safari/Relay zero-freeze PiP, fullscreen auto-hide controls, **share takeover consent modal** always on top), **self-healing 3+ party Video & Voice Call Mesh** (camera auto-orient & manual rotate, instant relay bootstrap, lazy WebRTC P2P stability, seamless reconnect handoff, **zero-bar resizable corner-drag floating call PiP** with bidirectional restore while audio-only stays minimized, PiP / Side-by-Side / Top-Bottom layouts, Fit/Cover & stream swap, optional audio/video denoise, remote mic/camera control), and **bundled real-time A/V + screen recording**.
- **LAN Drive (`共享盘`)**: Zero-config virtual shared folder (`File System Access API` or directory fallback) — browse trees, preview inline, download on demand, and **permission-gated write / upload** (prompting the host or controlled by persistent settings toggles).
- **Cloud Mount (`云盘`)**: WebDAV & S3-compatible (pure WebCrypto AWS SigV4) browser with 1-click forward to any online Kwikr peer.
- **WebSSH + SFTP v3 (`SSH`)**: Pure WebCrypto SSH2 (`ecdh-sha2-nistp256`, `aes256-gcm@openssh.com` / CTR + HMAC) supporting password, `keyboard-interactive`, and **private key auth** (PKCS#8 Ed25519 / ECDSA P-256 / RSA & OpenSSH Ed25519), local bookmarks, live encrypted terminal broadcast, built-in **TCP banner probe**, clear/copy/reconnect controls, and SFTP v3 browser.
- **Remote Assist (`远程协助`)**: Unified two-track assistance — **Live Web Assist** (exclusive owner of **smooth Catmull-Rom continuous laser pointer trails**, viewer-hidden floating **Document PiP Laser HUD**, optional **OS-level laser overlay** via companion `/laser` with capture exclusion, and encrypted voice toggle) and **VNC (RFB 3.3/3.7/3.8)** with single-file zero-dependency Python companion (`companion/kwikr-companion.py`) including built-in LAN `/tcp` WebSocket bridge.
- **Polished Cross-Platform UX**: Complete `中文 / EN` parity with disciplined CJK-number spacing, accurate iOS vs iPadOS Safari detection, flat inline SVG lock & call icons, unified SVG `<select>` arrows across ChromeOS/iPadOS/macOS, strict device-ID peer deduplication (zero ghost/duplicate call tiles or jump-switching), busy guards & end-of-session sync, network-first HTML Service Worker (`kwikr-shell-v32`), full-bleed opaque Safari favicon icons, and responsive mobile/tablet layout.

## Self-Hosted Edge Node (`edge/` · `kwikr-edge`)

A zero-dependency single-binary **Go** daemon (`~7.3 MB` static `linux/arm64` compatible with OpenWrt `musl`) providing a private KTP/1 relay, 24×7 always-on E2EE LAN Drive & Inbox, SSRF-hardened `/tcp` & `/api/proxy` gateways, Wake-on-LAN, and an opt-in built-in pure-Go **STUN/TURN** UDP server (RFC 5389 / RFC 5766).

- Documentation & OpenWrt `procd` / Nginx templates: [edge/README.md](./edge/README.md)
- Prebuilt `linux-amd64` & `linux-arm64` static binaries are published automatically via GitHub Actions on each `v*` tag under **GitHub Releases** (never committed to git or deployed to Cloudflare Pages).

## Run Locally (Zero Dependencies)

```bash
node server/kwikr-server.mjs --port 8787
python3 companion/kwikr-companion.py --port 5908  # optional desktop companion
```

## License

Licensed under **GPL-3.0** — see [LICENSE](./LICENSE). Third-party notices: [THIRD-PARTY.md](./THIRD-PARTY.md). Protocol spec: [PROTOCOL.md](./PROTOCOL.md).

# Kwikr

**Kwikr** is a proxy-proof, end-to-end encrypted cross-platform transfer, multi-party call, remote assistance, edge services, and control-board workspace (`v1.0.0`, powered by **KTP/1**) — organized into 7 clean tabs: **Transfer · LAN Drive · Cloud · SSH · Assist · Edge · Board**.

- **Live App**: [https://kwikr.pages.dev/](https://kwikr.pages.dev/)
- **Source Repo**: [https://github.com/psprt/Kwikr](https://github.com/psprt/Kwikr)
- **Releases (`kwikr-edge` Binaries)**: [https://github.com/psprt/Kwikr/releases/latest](https://github.com/psprt/Kwikr/releases/latest)
- **Protocol Spec**: [PROTOCOL.md](./PROTOCOL.md)

## Core Capabilities

- **Transfer (`互传`)**: Auto LAN discovery + 6-digit Personal Space + in-app QR scanner (`BarcodeDetector` + local `jsQR`), global drag-and-drop overlay, **broadcast send to all online peers**, **transfer history & 1-click resend**, **batch & folder ZIP transfer**, chunk-level breakpoint resume (`ktp-resume`), **clipboard text, image, and file recognition (PDF, docs, archives, etc.) via `Ctrl/⌘ + V`**, **burn-after-read encrypted clipboard (`5 分钟后自动销毁`)**, **reply-quoted encrypted text messages**, ephemeral dead-drops (`#d=XXXXXX`), cross-device **Handoff (`接力`)**, and pinned/aliased devices.
- **Edge Services (`边缘服务`)**: Dedicated `KTP/1` node management view for `kwikr-edge v1.1.0` capabilities, masked scoped access grants (`KTP Grants`), reverse proxy endpoints (`KTP Funnel`), named SSH relay targets (`KTP Shell`), and one-click Wake-on-LAN.
- **Control Board (`控制面板` / `Kwik Board`)**: Built-in bilingual monitoring & policy board with silent API auto-detection (supporting **Kwik** Control API as well as standard External Controller APIs), non-numeric hostname & Tailscale MagicDNS support, keyboard shortcuts (`Enter`, `Cmd/Ctrl + K`, `/`, `Esc`), `smart` group support, bilingual `Secret（可选）` / `Secret (optional)` placeholder, expandable policy group cards with latency testing & sorting, live TX/RX throughput waveform & memory monitoring, active/closed connections inspector with Kill, searchable rules & provider updates, filtered live logs, DNS query / runtime config inspection, `Kwik` diagnostics (`Explain`, `NL Rule`, `AI Sandbox`, `KTP/1`, **`ConnTrace` Timeline Drawer**, **MITM `RewriteDiff` highlight diff view**, Prometheus `/metrics`), standalone offline **`Kwik Board`** (`/board` / `board.html`), and same-origin **`/ui/`** fallback button for HTTPS→HTTP Mixed Content (incl. iOS Safari).
- **Screen Cast & Multi-Party Calls**: Clean **Screen Cast** (`Native` / `1080p` / `720p` / `Eco` live quality switching, `detail` contentHint, true 90° auto-orientation & manual rotate, zoom `+/−`, Safari/Relay zero-freeze PiP, fullscreen auto-hide controls, and **always-on-top share takeover consent**), **self-healing 3+ party Video & Voice Call Mesh** (camera auto-orient & manual rotate, instant relay bootstrap, lazy WebRTC P2P stability, seamless reconnect handoff, **zero-bar resizable corner-drag floating call PiP** with bidirectional restore while audio-only stays minimized, PiP / Side-by-Side / Top-Bottom layouts, Fit/Cover & stream swap, optional audio/video denoise, remote mic/camera control), **custom TURN server settings** for strict WAN NAT traversal, and **bundled real-time A/V + screen recording**.
- **LAN Drive (`共享盘`)**: Zero-config virtual shared folder (`File System Access API` or directory fallback) — browse trees, preview inline, download on demand, and **permission-gated write / upload** (prompting the host or controlled by persistent settings toggles).
- **Cloud Mount (`云盘`)**: WebDAV & S3-compatible (pure WebCrypto AWS SigV4) browser with 1-click forward to any online Kwikr peer.
- **WebSSH + SFTP v3 (`SSH`)**: Pure WebCrypto SSH2 (`ecdh-sha2-nistp256`, `aes256-gcm@openssh.com` / CTR + HMAC) supporting password, `keyboard-interactive`, and **private key auth** (PKCS#8 Ed25519 / ECDSA P-256 / RSA & OpenSSH Ed25519), local bookmarks, live encrypted terminal broadcast, built-in **TCP banner probe**, clear/copy/reconnect controls, and SFTP v3 browser.
- **Remote Assist (`远程协助`)**: Unified two-track assistance — **Live Web Assist** (**smooth Catmull-Rom continuous laser pointer trails**, viewer-hidden floating **Document PiP Laser HUD**, optional **OS-level laser overlay** via companion `/laser` with capture exclusion, and encrypted voice toggle) and **VNC (RFB 3.3/3.7/3.8)** with single-file zero-dependency Python companion (`companion/kwikr-companion.py`) including a built-in LAN `/tcp` WebSocket bridge.
- **Cross-Platform Craft**: Complete `中文 / EN` parity with reactive observer sync and disciplined CJK-number spacing, accurate iOS vs iPadOS Safari detection, immediate & forced RTT probing (`ensureAlive(true)`), flat inline SVG iconography, unified SVG `<select>` arrows across all controls (including both online and offline `Kwik Board`), strict `deviceId` peer deduplication (zero ghost/duplicate call tiles or jump-switching), network-first HTML Service Worker (`kwikr-shell-v48`), full-bleed opaque Safari favicons, and responsive mobile/tablet layouts.

## Self-Hosted Edge Node (`edge/` · `kwikr-edge` `v1.1.0`)

A zero-dependency single-binary **Go** daemon statically linked for OpenWrt (`musl`), NAS boxes, and lightweight Linux hosts (`linux/arm64` **6.44 MiB**, `linux/amd64` **6.84 MiB** — shown as `6.44 MB` / `6.84 MB` on GitHub Releases):

- **Pure Single-File Operation by Default**: Generates an ephemeral P-256 ECDH identity strictly in memory and logs to stderr only — **zero profile, cache, key, or log files written to disk** unless you explicitly configure `-drive` / `-inbox` (uploads use a temporary `.kwikr-part-<txId>` file inside the target directory, atomically renamed on completion or removed on cancel/shutdown).
- **Private KTP/1 Relay & 24×7 Headless Peer**: Unified LAN / Tailscale / IPv6 room grouping (immune to transparent-proxy / Fake-IP splitting), always-on encrypted **LAN Drive**, **Drop-to-Home Inbox**, `/status`, and `/wol`.
- **Hardened Gateways**: `/tcp` WebSocket ↔ TCP bridge (CIDR allowlist + DNS rebinding guard), `/api/proxy` SSRF-hardened CORS proxy, `/api/wol`, and `/api/health`.
- **Opt-In Built-In Pure-Go STUN/TURN (RFC 5389 / RFC 5766)**: Disabled by default; supports static credentials, HMAC-SHA1 `sharedSecret`, `publicIp`, or **dynamic public IP DDNS auto-refresh (`turn.publicHost`)** with SSRF protection blocking relays to loopback/private/metadata ranges.
- **Automated Releases**: Prebuilt `kwikr-edge-linux-amd64`, `kwikr-edge-linux-arm64`, and `SHA256SUMS.txt` are built and published by GitHub Actions ([`.github/workflows/release-edge.yml`](./.github/workflows/release-edge.yml)) on each `v*` tag — never committed to git or deployed to Cloudflare Pages.
- **Docs & Templates**: [edge/README.md](./edge/README.md) (CLI flags, `config.example.json`, OpenWrt `procd` init script, Nginx TLS proxy config).

## Repository Layout

```text
public/         Zero-build PWA frontend (index.html, KTP/1 protocol, SSH/VNC/Cloud/AV/QR, sw.js)
functions/      Cloudflare Pages Functions (/ws, /tcp, /api/health, /api/proxy)
src/worker.js   Optional Cloudflare Workers Durable Object entry
server/         Zero-dependency local Node.js dev & relay server (kwikr-server.mjs)
companion/      Zero-dependency Python desktop companion for VNC /tcp & OS laser overlay
edge/           Zero-dependency Go edge daemon (KTP/1 relay, E2EE peer, STUN/TURN, tests & deploy/)
```

## Run, Test & Build Locally

```bash
# Local web app + relay server (zero dependencies)
node server/kwikr-server.mjs --port 8787

# Optional desktop companion (VNC LAN bridge + OS laser overlay)
python3 companion/kwikr-companion.py --port 5908

# Run kwikr-edge Go tests (race detector) & JS ↔ Go E2EE interop tests
cd edge && go test -v -race ./...
node ./test_js_interop.mjs

# Cross-compile static linux/amd64 + linux/arm64 binaries into edge/dist/
bash edge/deploy/build.sh
```

## License

Licensed under **GPL-3.0** — see [LICENSE](./LICENSE). Third-party notices: [THIRD-PARTY.md](./THIRD-PARTY.md). Protocol spec: [PROTOCOL.md](./PROTOCOL.md).

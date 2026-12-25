# Kwikr

**Kwikr** is a proxy-proof, end-to-end encrypted cross-platform LAN & personal-mesh file transfer and screen sharing platform powered by **KTP/1**.

Built to solve pairing, discovery, and cross-platform sharing failures that affect LAN transfer tools when devices run network proxies, VPNs, **TUN**, or **Fake-IP** routing.

## Highlights

- **Proxy-Immune Discovery**: Auto LAN discovery when exit IPs match, plus **6-digit pairing code / local SVG QR / saved Personal Space (`#s=XXXXXX`)** that works across different proxy exit nodes, VPNs, Wi-Fi, 5G, and Crostini NAT.
- **In-App QR Scanner**: Built-in camera viewfinder & photo picker scanner using native `BarcodeDetector` with local `jsQR` fallback (offline-ready on iOS Safari, Android, ChromeOS, macOS, Windows, and Linux).
- **KTP/1 Hybrid Dual-Transport**: Races Direct WebRTC DataChannel (`host`/`srflx`, 3.5s timeout) against a TLS WebSocket E2EE Binary Relay (`wss://:443`) — never hangs on "Connecting…".
- **Cross-Platform Screen Sharing (`KTP/1 Media`)**: Hybrid WebRTC `MediaStream` (30–60 fps direct LAN/P2P) with automatic fallback to AES-256-GCM encrypted frame relay (`FRAME_VIDEO = 0x02` over TLS 443 WebSocket), plus encrypted remote laser pointer. On iOS Safari (where WebKit does not expose `getDisplayMedia`), viewing desktop screens works natively and live **Camera / Desk Cast** is available in-browser.
- **Mandatory E2EE**: Ephemeral ECDH P-256 + HKDF-SHA-256 + AES-256-GCM per chunk, video frame, and metadata, 4-char SAS code, streaming SHA-256 integrity verification.
- **Zero External Runtime Dependencies**: Pure vanilla frontend + local SVG QR generator + local `jsQR` decoder + streaming SHA-256.
- **Cloudflare Pages + Worker DO Deployment**: Served via **Cloudflare Pages** (`https://kwikr.pages.dev`) with Pages Functions bound internally to the `KwikrRoom` SQLite Durable Object Worker container — plus a zero-dependency local Node.js server option.

## Run Locally (Zero Dependencies)

```bash
node server/kwikr-server.mjs --port 8787
```

Open `http://127.0.0.1:8787` on multiple devices or tabs.

## Deploy to Cloudflare

- **Durable Object Container (Worker)**: `npx wrangler deploy` (hosts `KwikrRoom` via `new_sqlite_classes = ["KwikrRoom"]` and WebSocket Hibernation API; users access the site exclusively through Pages).
- **Frontend & `/ws` Proxy (Pages)**: Deploy `public/` and `functions/` with `wrangler.pages.toml` bindings so traffic routes through `https://kwikr.pages.dev`.

## Using Behind a Network Proxy / VPN

1. Click **Scan** or **Pair** on Device A/B to generate, scan, or enter a 6-digit code.
2. Toggle **Save as Personal Space** — both devices permanently remember the room even when switching proxy nodes or networks.
3. For strict TUN modes that drop UDP, switch **Settings → Transport Mode** to **E2EE Relay Only** (both file transfers and screen sharing stay fast and encrypted over TLS 443).

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](./LICENSE).
Third-party notices: [THIRD-PARTY.md](./THIRD-PARTY.md).
Protocol specification: [PROTOCOL.md](./PROTOCOL.md).

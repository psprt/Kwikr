# Kwikr

**Kwikr** is a proxy-proof, end-to-end encrypted cross-platform LAN & personal-mesh transfer platform powered by **KTP/1**.

Built to solve pairing and discovery failures that affect LocalSend / PairDrop / FydeDrop when devices run **transparent proxy**, **Clash**, **TUN**, or **Fake-IP** proxies.

## Highlights

- **Proxy-Immune Discovery**: Auto LAN discovery when exit IPs match, plus **6-digit pairing code / local SVG QR / saved Personal Space (`#s=XXXXXX`)** that works across different proxy exit nodes, VPNs, Wi-Fi, 5G, and Crostini NAT.
- **KTP/1 Hybrid Dual-Transport**: Races Direct WebRTC DataChannel (`host`/`srflx`, 3.5s timeout) against a TLS WebSocket E2EE Binary Relay (`wss://:443`) — never hangs on "Connecting…".
- **Mandatory E2EE**: Ephemeral ECDH P-256 + HKDF-SHA-256 + AES-256-GCM per chunk & metadata, 4-char SAS code, streaming SHA-256 integrity verification.
- **Zero External Runtime Dependencies**: Pure vanilla frontend + local SVG QR generator + streaming SHA-256.
- **Dual Deployment**: Cloudflare Workers (Free Tier + SQLite Durable Object) OR zero-dependency local Node.js server.

## Run Locally (Zero Dependencies)

```bash
node server/kwikr-server.mjs --port 8787
```

Open `http://127.0.0.1:8787` on multiple devices or tabs.

## Deploy to Cloudflare Workers (Free Tier)

```bash
npx wrangler deploy
```

`wrangler.toml` uses `[assets]` + `new_sqlite_classes = ["KwikrRoom"]` with the WebSocket Hibernation API.

## Using with transparent proxy / Clash

1. Click **Pair / QR** on Device A to generate a 6-digit code and scan/enter it on Device B.
2. Toggle **Save as Personal Space** — both devices permanently remember the room even when switching proxy nodes or networks.
3. For strict TUN modes that drop UDP, switch **Settings → Transport Mode** to **Relay Only (E2EE)**.

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](./LICENSE).
Protocol specification: [PROTOCOL.md](./PROTOCOL.md).

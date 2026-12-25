# Kwikr Transfer Protocol (KTP/1)

KTP/1 is a lightweight, proxy-immune hybrid transfer, media, and collaboration protocol built for reliable operation across network proxies, VPNs, **TUN**, **Fake-IP**, and VM NAT environments.

## 1. Discovery & Encryption
- **Auto LAN** (`lan:<sha256(ip)>`), **Personal Space** (`space:<CODE>`), **Dead-Drop** (`space:DROP<CODE>`).
- Ephemeral **ECDH P-256** + **HKDF-SHA-256** + **AES-256-GCM** per frame, signal, chunk, and note, with 4-hex-char **SAS code**.

## 2. Binary Envelope & Inner Frames
- Outer relay envelope: `[0x12, toLen, toId, fromLen, fromId, inner...]` (server overwrites `fromId`).
- Inner KTP/1 frame: `[0x4B, 0x01, type, flags, txId(8B), idx(4B), iv(12B), AES-GCM ciphertext+tag]` where `type` is `0x01` (`FRAME_CHUNK`), `0x02` (`FRAME_VIDEO`), or `0x03` (`FRAME_AUDIO`).

## 3. Control Signals (All E2EE via `encryptJson`)
- Transfer & Resume: `ktp-offer`, `ktp-accept` (with `resumeFrom`), `ktp-reject`, `ktp-ack`, `ktp-done`, `ktp-verified`, `ktp-cancel`.
- Media & Voice: `ktp-media-*`, `ktp-pointer`, `ktp-voice-*`.
- Virtual Drive: `ktp-drive-announce`, `ktp-drive-list-req`/`res`, `ktp-drive-fetch-req`.
- Collaboration & Utilities: `ktp-wb` (whiteboard), `ktp-handoff` (cross-device link/timestamp/page handoff), `ktp-note` (live Markdown+LaTeX note sync), `ktp-term-bc` (SSH terminal broadcast & collaborative input).

## 4. Gateway Endpoints
- `/tcp?host=<h>&port=<p>`: WebSocket ↔ TCP bridge for client-side SSH2 (password/pubkey/SFTP) & VNC RFB (edge SSRF-hardened).
- `/api/proxy?url=<encoded>`: CORS pass-through for WebDAV / S3 (edge SSRF-hardened).
- `/api/probe?host=<h>&port=<p>`: TCP reachability & RTT JSON probe (edge SSRF-hardened; LAN hosts supported on local `kwikr-server.mjs`).

# Kwik Transfer Protocol (KTP/1 · App v1.0.0)

KTP/1 is a lightweight, proxy-immune hybrid transfer, multi-party media, and remote-workspace protocol built for reliable operation across network proxies, VPNs, **TUN**, **Fake-IP**, and VM NAT environments.

## 1. Discovery & Encryption
- **Auto LAN** (`lan:<sha256(ip)>`, IPv6 `/64`-grouped), **Personal Space** (`space:<CODE>`), **Dead-Drop** (`space:DROP<CODE>`).
- Ephemeral **ECDH P-256** + **HKDF-SHA-256** + **AES-256-GCM** with deterministic 96-bit counter nonce (`32-bit random salt || 64-bit monotonic counter`) per frame, zero per-frame RNG syscall, and 4-hex-char **SAS code**.

## 2. Binary Envelope, Inner Frames & 3-Tier QoS
- Outer relay envelope: `[0x12, toLen, toId, fromLen, fromId, inner...]` (server overwrites `fromId`).
- Inner KTP/1 frame: `[0x4B, 0x01, type, flags, txId(8B), idx(4B), iv(12B), AES-GCM ciphertext+tag]`. The full **28-byte header** (`[0x4B, 0x01, type, flags, txId(8B), idx(4B), iv(12B)]`) is authenticated as AES-256-GCM **AAD** (`additionalData`) so relays cannot tamper with `type`, `flags`, `txId`, or `idx`. For machine-to-machine tunnels (`/ktp-exit`, `/ktp-ssh`), `keyMode: "dir-v1"` derives **separate C2S and S2C keys** via HKDF-SHA-256 and mixes `sha256(authSecret)` into the HKDF salt to cryptographically bind sessions to the grant/token credential (removing reliance on the 16-bit SAS code). `type` is:
  - `0x01` (`FRAME_CHUNK`, Tier 2 bulk, dynamic 48KB/128KB negotiated chunk + AIMD cwnd 16..96 + 6-way parallel RX decrypt with reorder buffer)
  - `0x02` (`FRAME_VIDEO`, Tier 1 adaptive screen/camera video relay)
  - `0x03` (`FRAME_AUDIO`, Tier 0 real-time voice/screen PCM)
  - `0x04` (`FRAME_POINTER`, Tier 0 compact batched laser pointer `[count(1B), ...(phase(1B), u16_x(2B), u16_y(2B))]`)
  - `0x05` (`FRAME_CTRL`, Tier 0 direct P2P RTT ping/pong micro-frame `[kind(1B), ts_f64(8B)]`)

## 3. Control Signals (All E2EE via `encryptJson` unless noted)
- Transfer & Resume: `ktp-offer` (includes `chunkSize`), `ktp-accept` (with `resumeFrom`), `ktp-reject`, `ktp-ack`, `ktp-done`, `ktp-verified`, `ktp-cancel`.
- Multi-Viewer Screen Share & Takeover: `ktp-media-*`, `ktp-media-orient` (auto-rotation telemetry), `ktp-media-announce`, `ktp-media-watch-req`, `ktp-media-takeover-req`/`res`, `ktp-pointer`.
- Multi-Party Call Mesh: `ktp-voice-*`, `ktp-call-announce`, `ktp-call-join`.
- Virtual Drive: `ktp-drive-announce`, `ktp-drive-list-req`/`res`, `ktp-drive-fetch-req`, permission-gated `ktp-drive-write-req`/`res`/`chunk`.
- Workspace Utilities: `ktp-handoff`, `ktp-term-bc`.

## 4. Gateway Endpoints
- `/tcp?host=<h>&port=<p>`: WebSocket ↔ TCP bridge for client-side SSH2 (password/pubkey/SFTP) & VNC RFB (edge SSRF-hardened).
- `/api/proxy?url=<encoded>`: CORS pass-through for WebDAV / S3 (edge SSRF-hardened).

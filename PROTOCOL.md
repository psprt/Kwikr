# Kwikr Transfer Protocol (KTP/1)

KTP/1 is a lightweight, proxy-immune hybrid transfer, media, and collaboration protocol designed for reliable operation across network proxies, VPNs, **TUN**, **Fake-IP**, and VM NAT environments.

## 1. Dual Discovery & Ephemeral Drops

1. **Auto LAN Bucket (`lan:<sha256(ip)>`)**: devices sharing the same exit IP discover each other instantly without pairing.
2. **Personal Space (`space:<CODE>`)**: 6–32 alphanumeric pairing code (or QR deep link `/#s=XXXXXX`), independent of public IP or exit node.
3. **Ephemeral Dead-Drop (`space:DROP<CODE>`)**: One-time pickup link `/#d=XXXXXX` with optional burn-after-download destruction once receiver SHA-256 verification completes.

## 2. Mandatory End-to-End Encryption

- Every peer generates an ephemeral **ECDH P-256** keypair per session.
- Pairwise shared secrets derive a **256-bit AES-GCM** key via **HKDF-SHA-256** (`salt: "Kwikr-KTP/1-Salt"`, `info: "Kwikr-AES-256-GCM"`).
- First 16 bits of `SHA-256(sharedBits)` form a 4-character uppercase hex **SAS verification code**.
- All control metadata, file chunks, video/audio frames, drive listings, and whiteboard strokes are encrypted end-to-end before leaving the browser.

## 3. Binary Relay Envelope & KTP/1 Frame Format

### Outer Relay Envelope (WebSocket binary message)
```
[0x12 (1B)] [toLen (1B)] [toId (UTF-8)] [fromLen (1B)] [fromId (UTF-8)] [inner KTP/1 frame...]
```
The server verifies the sender socket and **overwrites `fromId`** with the authenticated peer ID before forwarding.

### Inner KTP/1 Encrypted Frame (WebRTC DataChannel & WSS Relay)
```
Offset  Size   Field
0       1      magic = 0x4B ('K')
1       1      version = 0x01
2       1      type = 0x01 (FRAME_CHUNK) | 0x02 (FRAME_VIDEO) | 0x03 (FRAME_AUDIO)
3       1      flags (CHUNK: FIRST/LAST; VIDEO: 0=JPEG, 1=WebP; AUDIO: reserved)
4       8      txId / sessionId (random 64-bit ID)
12      4      chunkIndex / frameSeq (uint32 big-endian)
16      12     iv (random 96-bit AES-GCM nonce)
28      N+16   AES-256-GCM ciphertext + auth tag (AAD = bytes 0..27)
```

## 4. Flow Control, Resume & Integrity

- `CHUNK_SIZE = 48 KiB`, `WINDOW_SIZE = 16` (768 KiB in flight).
- Receiver sends `ktp-ack` (`nextIdx`) every 4 chunks and on `FLAG_LAST`.
- **Breakpoint Resume**: Interrupted transfers store verified chunks keyed by `(peerId, name, size, totalChunks)`. Re-offering includes `resumeFrom` inside `ktp-accept`; sender hashes `0..resumeFrom-1` for final full-file SHA-256 verification and transmits only remaining chunks.

## 5. KTP/1 Media, Voice, LAN Drive & Whiteboard Signals

- **Screen Share Pro**: `ktp-media-invite` (`source`, `audio`, `quality: hd|smooth|eco`), `ktp-media-accept`/`reject`/`stop`/`mode`, dedicated `mediaPc` WebRTC stream + automatic `FRAME_VIDEO` relay fallback, `ktp-pointer` encrypted coordinates.
- **Voice Intercom**: `ktp-voice-invite`/`accept`/`reject`/`stop`/`sdp`/`ice`, dedicated `voicePc` audio stream + `FRAME_AUDIO` relay fallback.
- **Virtual Shared Folder (LAN Drive)**: `ktp-drive-announce`, `ktp-drive-list-req`/`res`, `ktp-drive-fetch-req` (streams files via standard KTP/1 chunks with SHA-256 check).
- **Collaborative Whiteboard**: `ktp-wb` encrypted stroke/undo/clear/paper events.

## 6. Gateway Endpoints (`/tcp` & `/api/proxy`)

- **`/tcp?host=<h>&port=<p>`**: Raw bidirectional WebSocket ↔ TCP tunnel used by client-side **SSH2** (`public/kwikr-ssh.js`) and **VNC RFB** (`public/kwikr-vnc.js`). Cloudflare Pages edge strictly blocks private/loopback/metadata IPs and ports `25`/`445`.
- **`/api/proxy?url=<encoded>`**: CORS pass-through for WebDAV and S3 requests lacking CORS headers (edge strictly blocks private/loopback/metadata IPs).

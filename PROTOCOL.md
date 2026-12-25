# Kwikr Transfer Protocol (KTP/1)

KTP/1 is a lightweight, proxy-immune hybrid transfer protocol built specifically to eliminate pairing and transfer failures under **transparent proxy**, **Clash**, **TUN**, **Fake-IP**, and VM NAT environments.

## 1. Dual Discovery

1. **Auto LAN Bucket (`lan:<sha256(ip)>`)**: devices sharing the same exit IP discover each other instantly without pairing.
2. **Personal Space (`space:<CODE>`)**: 6–32 alphanumeric pairing code (or QR deep link `/#s=XXXXXX`). Completely independent of public IP, proxy exit node, Wi-Fi/5G, or container NAT. Devices save a Personal Space locally and permanently auto-discover across proxies.

## 2. Mandatory End-to-End Encryption

- Every peer generates an ephemeral **ECDH P-256** keypair per session.
- Pairwise shared secrets derive a **256-bit AES-GCM** key via **HKDF-SHA-256** (`salt: "Kwikr-KTP/1-Salt"`, `info: "Kwikr-AES-256-GCM"`).
- First 16 bits of `SHA-256(sharedBits)` form a 4-character uppercase hex **SAS verification code** shown beside both devices.
- File metadata (`name`, `size`, `mime`), clipboard text drops, and every file chunk are encrypted end-to-end **before** leaving the browser. The relay never sees plaintext or filenames.

## 3. Binary Relay Envelope & KTP/1 Chunk Frame

### Outer Relay Envelope (WebSocket binary message)
```
[0x12 (1B)] [toLen (1B)] [toId (UTF-8)] [fromLen (1B)] [fromId (UTF-8)] [inner KTP/1 frame...]
```
The server verifies the sender socket and **overwrites `fromId`** with the authenticated peer ID before forwarding.

### Inner KTP/1 Encrypted Chunk Frame (used identically on WebRTC DataChannel & WSS Relay)
```
Offset  Size   Field
0       1      magic = 0x4B ('K')
1       1      version = 0x01
2       1      type = 0x01 (CHUNK)
3       1      flags (bit 0: FIRST, bit 1: LAST)
4       8      transferId (random 64-bit ID)
12      4      chunkIndex (uint32 big-endian)
16      12     iv (random 96-bit AES-GCM nonce)
28      N+16   AES-256-GCM ciphertext + auth tag (AAD = bytes 0..27)
```

## 4. Flow Control & Integrity

- `CHUNK_SIZE = 48 KiB`, `WINDOW_SIZE = 16` (768 KiB in flight).
- Receiver sends `ktp-ack` (`nextIdx`) every 4 chunks and on `FLAG_LAST`.
- Both sides compute a streaming **SHA-256** digest (`Sha256`, zero extra memory). Transfer completes only after sender digest matches receiver digest.

## 5. Happy-Eyeballs Transport Racing

- **`auto` (default)**: Attempts direct WebRTC DataChannel (`host` LAN / `srflx` P2P) while racing a strict **3.5s** fallback timer. If transparent proxy/TUN blocks UDP or mDNS, traffic flows immediately over TLS WebSocket E2EE Binary Relay (`wss://:443`).
- **`relay`**: Skips ICE probing and immediately uses encrypted WSS relay — fastest under strict TUN/Fake-IP.
- **`p2p`**: Prefers direct WebRTC P2P, still safely falls back to encrypted relay on failure.

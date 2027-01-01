package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

const (
	EnvelopeMagic = 0x12
	KTPMagic      = 0x4B // 'K'
	KTPVersion    = 0x01
	FrameChunk    = 0x01
	FrameVideo    = 0x02
	FrameAudio    = 0x03
	FramePointer  = 0x04
	FrameCtrl     = 0x05
	FlagFirst     = 0x01
	FlagLast      = 0x02
	HeaderLen     = 28 // [magic(1), ver(1), type(1), flags(1), txId(8), chunkIdx(4), iv(12)]
)

var (
	ktpHKDFSalt = []byte("Kwikr-KTP/1-Salt")
	ktpHKDFInfo = []byte("Kwikr-AES-256-GCM")
)

// KTPFrame represents a decrypted inner KTP/1 binary frame.
type KTPFrame struct {
	Type       byte
	Flags      byte
	TxID       string
	ChunkIndex uint32
	Plain      []byte
}

// CounterNonce generates deterministic NIST SP 800-38D 96-bit nonces:
// 32-bit random salt || 64-bit monotonic counter.
type CounterNonce struct {
	salt [4]byte
	ctr  atomic.Uint64
}

// NewCounterNonce creates a CounterNonce initialized with a random 4-byte salt.
func NewCounterNonce() *CounterNonce {
	cn := &CounterNonce{}
	_, _ = io.ReadFull(rand.Reader, cn.salt[:])
	return cn
}

// Next writes the next unique 12-byte nonce into dst[0:12].
func (cn *CounterNonce) Next(dst []byte) {
	copy(dst[0:4], cn.salt[:])
	v := cn.ctr.Add(1)
	binary.BigEndian.PutUint64(dst[4:12], v)
}

// GenerateECDHKey generates an ephemeral P-256 keypair and exports its public JWK.
func GenerateECDHKey() (*ecdh.PrivateKey, map[string]any, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	raw := priv.PublicKey().Bytes() // 0x04 || X(32) || Y(32)
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, nil, errors.New("unexpected P-256 public key encoding")
	}
	jwk := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
		"ext": true,
	}
	return priv, jwk, nil
}

// ImportPublicJWK imports a P-256 public key from a WebCrypto JWK map.
func ImportPublicJWK(jwk map[string]any) (*ecdh.PublicKey, error) {
	if jwk == nil {
		return nil, errors.New("nil public JWK")
	}
	kty, _ := jwk["kty"].(string)
	crv, _ := jwk["crv"].(string)
	if kty != "EC" || crv != "P-256" {
		return nil, fmt.Errorf("unsupported JWK kty=%q crv=%q", kty, crv)
	}
	xStr, _ := jwk["x"].(string)
	yStr, _ := jwk["y"].(string)
	xBytes, err := base64.RawURLEncoding.DecodeString(xStr)
	if err != nil || len(xBytes) == 0 || len(xBytes) > 32 {
		return nil, errors.New("invalid JWK x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yStr)
	if err != nil || len(yBytes) == 0 || len(yBytes) > 32 {
		return nil, errors.New("invalid JWK y coordinate")
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1+(32-len(xBytes)):33], xBytes)
	copy(uncompressed[33+(32-len(yBytes)):65], yBytes)
	return ecdh.P256().NewPublicKey(uncompressed)
}

// hkdfSHA256 implements RFC 5869 HKDF with SHA-256 using only stdlib crypto.
func hkdfSHA256(secret, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	_, _ = extract.Write(secret)
	prk := extract.Sum(nil)

	out := make([]byte, 0, length)
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		h := hmac.New(sha256.New, prk)
		_, _ = h.Write(prev)
		_, _ = h.Write(info)
		_, _ = h.Write([]byte{counter})
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

// DeriveSession performs ECDH P-256 + HKDF-SHA-256 key derivation and computes the 4-hex SAS code.
func DeriveSession(priv *ecdh.PrivateKey, peerPubJWK map[string]any) (aesKey []byte, sas string, err error) {
	peerPub, err := ImportPublicJWK(peerPubJWK)
	if err != nil {
		return nil, "", err
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, "", err
	}
	aesKey = hkdfSHA256(shared, ktpHKDFSalt, ktpHKDFInfo, 32)
	sum := sha256.Sum256(shared)
	sas = fmt.Sprintf("%04X", binary.BigEndian.Uint16(sum[0:2]))
	return aesKey, sas, nil
}

// DeriveDirectionalSession derives separate C2S and S2C AES-256-GCM keys via HKDF-SHA-256
// and mixes sha256(authBinding) into the salt when provided.
func DeriveDirectionalSession(priv *ecdh.PrivateKey, peerPubJWK map[string]any, authBinding string) (c2sKey, s2cKey []byte, sas string, err error) {
	peerPub, err := ImportPublicJWK(peerPubJWK)
	if err != nil {
		return nil, nil, "", err
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, nil, "", err
	}
	salt := ktpHKDFSalt
	if authBinding != "" {
		h := sha256.New()
		_, _ = h.Write(ktpHKDFSalt)
		_, _ = h.Write([]byte{0x00})
		bSum := sha256.Sum256([]byte(authBinding))
		_, _ = h.Write(bSum[:])
		salt = h.Sum(nil)
	}
	c2sKey = hkdfSHA256(shared, salt, []byte("Kwikr-KTP/1-C2S"), 32)
	s2cKey = hkdfSHA256(shared, salt, []byte("Kwikr-KTP/1-S2C"), 32)
	sum := sha256.Sum256(shared)
	sas = fmt.Sprintf("%04X", binary.BigEndian.Uint16(sum[0:2]))
	return c2sKey, s2cKey, sas, nil
}

// SessionCipher caches an AES-256-GCM AEAD instance for repeated frame encrypt/decrypt.
type SessionCipher struct {
	gcm cipher.AEAD
}

func NewSessionCipher(aesKey []byte) (*SessionCipher, error) {
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, err
	}
	return &SessionCipher{gcm: gcm}, nil
}

func (sc *SessionCipher) EncryptFrame(frameType, flags byte, txIDHex string, chunkIdx uint32, nonce *CounterNonce, plain []byte) ([]byte, error) {
	out := make([]byte, HeaderLen, HeaderLen+len(plain)+sc.gcm.Overhead())
	out[0] = KTPMagic
	out[1] = KTPVersion
	out[2] = frameType
	out[3] = flags
	txIDToBytes(txIDHex, out[4:12])
	binary.BigEndian.PutUint32(out[12:16], chunkIdx)
	if nonce != nil {
		nonce.Next(out[16:28])
	} else if _, err := io.ReadFull(rand.Reader, out[16:28]); err != nil {
		return nil, err
	}
	header := out[:HeaderLen]
	out = sc.gcm.Seal(out, header[16:28], plain, header)
	return out, nil
}

func (sc *SessionCipher) DecryptFrame(frame []byte) (*KTPFrame, error) {
	if len(frame) < HeaderLen+16 || frame[0] != KTPMagic || frame[1] != KTPVersion {
		return nil, errors.New("invalid KTP/1 frame header")
	}
	header := frame[:HeaderLen]
	plain, err := sc.gcm.Open(nil, header[16:28], frame[HeaderLen:], header)
	if err != nil {
		return nil, err
	}
	return &KTPFrame{
		Type:       header[2],
		Flags:      header[3],
		TxID:       hex.EncodeToString(header[4:12]),
		ChunkIndex: binary.BigEndian.Uint32(header[12:16]),
		Plain:      plain,
	}, nil
}

func newGCM(aesKey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptJSON encrypts v as JSON with AES-256-GCM (random 12B IV, nil AAD), returning base64(iv || ct+tag).
func EncryptJSON(aesKey []byte, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(aesKey)
	if err != nil {
		return "", err
	}
	iv := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	packed := make([]byte, 12, 12+len(plain)+gcm.Overhead())
	copy(packed, iv)
	packed = gcm.Seal(packed, iv, plain, nil)
	return base64.StdEncoding.EncodeToString(packed), nil
}

// DecryptJSON decrypts a base64(iv || ct+tag) payload into out.
func DecryptJSON(aesKey []byte, b64 string, out any) error {
	packed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return err
	}
	if len(packed) < 12+16 {
		return errors.New("ciphertext too short")
	}
	gcm, err := newGCM(aesKey)
	if err != nil {
		return err
	}
	plain, err := gcm.Open(nil, packed[:12], packed[12:], nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, out)
}

// NewTxID generates a 16-char lowercase hex transaction ID (8 random bytes).
func NewTxID() string {
	var b [8]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return hex.EncodeToString(b[:])
}

func txIDToBytes(idStr string, dst []byte) {
	for i := 0; i < 8; i++ {
		dst[i] = 0
	}
	raw, err := hex.DecodeString(idStr)
	if err == nil {
		copy(dst[:8], raw)
		return
	}
	// Match JS parseInt fallback loosely byte-by-byte if non-hex input occurs
	for i := 0; i < 8 && i*2 < len(idStr); i++ {
		end := i*2 + 2
		if end > len(idStr) {
			end = len(idStr)
		}
		var v byte
		_, _ = fmt.Sscanf(idStr[i*2:end], "%x", &v)
		dst[i] = v
	}
}

// EncryptKTPFrame encodes and encrypts a KTP/1 binary frame with the 28-byte header as AAD.
func EncryptKTPFrame(aesKey []byte, frameType, flags byte, txIDHex string, chunkIdx uint32, nonce *CounterNonce, plain []byte) ([]byte, error) {
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, HeaderLen, HeaderLen+len(plain)+gcm.Overhead())
	out[0] = KTPMagic
	out[1] = KTPVersion
	out[2] = frameType
	out[3] = flags
	txIDToBytes(txIDHex, out[4:12])
	binary.BigEndian.PutUint32(out[12:16], chunkIdx)
	if nonce != nil {
		nonce.Next(out[16:28])
	} else if _, err := io.ReadFull(rand.Reader, out[16:28]); err != nil {
		return nil, err
	}
	header := out[:HeaderLen]
	out = gcm.Seal(out, header[16:28], plain, header)
	return out, nil
}

// DecryptKTPFrame verifies header & AES-256-GCM tag (with 28B header as AAD) and returns plaintext.
func DecryptKTPFrame(aesKey []byte, frame []byte) (*KTPFrame, error) {
	if len(frame) < HeaderLen+16 || frame[0] != KTPMagic || frame[1] != KTPVersion {
		return nil, errors.New("invalid KTP/1 frame header")
	}
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, err
	}
	header := frame[:HeaderLen]
	plain, err := gcm.Open(nil, header[16:28], frame[HeaderLen:], header)
	if err != nil {
		return nil, err
	}
	return &KTPFrame{
		Type:       header[2],
		Flags:      header[3],
		TxID:       hex.EncodeToString(header[4:12]),
		ChunkIndex: binary.BigEndian.Uint32(header[12:16]),
		Plain:      plain,
	}, nil
}

// WrapRelayEnvelope builds [0x12, toLen, toId, fromLen, fromId, inner...].
func WrapRelayEnvelope(toID, fromID string, inner []byte) []byte {
	out := make([]byte, 2+len(toID)+1+len(fromID)+len(inner))
	out[0] = EnvelopeMagic
	out[1] = byte(len(toID))
	copy(out[2:], toID)
	off := 2 + len(toID)
	out[off] = byte(len(fromID))
	off++
	copy(out[off:], fromID)
	off += len(fromID)
	copy(out[off:], inner)
	return out
}

// UnwrapRelayEnvelope parses [0x12, toLen, toId, fromLen, fromId, inner...].
func UnwrapRelayEnvelope(data []byte) (toID, fromID string, inner []byte, ok bool) {
	if len(data) < 4 || data[0] != EnvelopeMagic {
		return "", "", nil, false
	}
	toLen := int(data[1])
	if 2+toLen+1 > len(data) {
		return "", "", nil, false
	}
	toID = string(data[2 : 2+toLen])
	fromLen := int(data[2+toLen])
	off := 3 + toLen + fromLen
	if off > len(data) {
		return "", "", nil, false
	}
	fromID = string(data[3+toLen : off])
	inner = data[off:]
	return toID, fromID, inner, true
}

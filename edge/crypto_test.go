package main

import (
	"bytes"
	"testing"
)

func TestECDHAndSessionDerivation(t *testing.T) {
	privA, pubA, err := GenerateECDHKey()
	if err != nil {
		t.Fatalf("GenerateECDHKey A: %v", err)
	}
	privB, pubB, err := GenerateECDHKey()
	if err != nil {
		t.Fatalf("GenerateECDHKey B: %v", err)
	}

	keyA, sasA, err := DeriveSession(privA, pubB)
	if err != nil {
		t.Fatalf("DeriveSession A: %v", err)
	}
	keyB, sasB, err := DeriveSession(privB, pubA)
	if err != nil {
		t.Fatalf("DeriveSession B: %v", err)
	}

	if !bytes.Equal(keyA, keyB) {
		t.Fatalf("derived AES keys mismatch")
	}
	if len(keyA) != 32 {
		t.Fatalf("expected 32-byte AES key, got %d", len(keyA))
	}
	if sasA != sasB || len(sasA) != 4 {
		t.Fatalf("SAS mismatch: %q vs %q", sasA, sasB)
	}
}

func TestJSONEncryptDecrypt(t *testing.T) {
	privA, _, _ := GenerateECDHKey()
	_, pubB, _ := GenerateECDHKey()
	key, _, err := DeriveSession(privA, pubB)
	if err != nil {
		t.Fatal(err)
	}

	in := map[string]any{"hello": "kwikr", "n": float64(42), "ok": true}
	ct, err := EncryptJSON(key, in)
	if err != nil {
		t.Fatalf("EncryptJSON: %v", err)
	}
	var out map[string]any
	if err := DecryptJSON(key, ct, &out); err != nil {
		t.Fatalf("DecryptJSON: %v", err)
	}
	if out["hello"] != "kwikr" || out["n"] != float64(42) || out["ok"] != true {
		t.Fatalf("unexpected decrypted JSON: %#v", out)
	}

	// Wrong key must fail
	otherKey := make([]byte, 32)
	if err := DecryptJSON(otherKey, ct, &out); err == nil {
		t.Fatalf("expected decryption failure with wrong key")
	}
}

func TestKTPFrameRoundtripAndAADTamper(t *testing.T) {
	privA, _, _ := GenerateECDHKey()
	_, pubB, _ := GenerateECDHKey()
	key, _, err := DeriveSession(privA, pubB)
	if err != nil {
		t.Fatal(err)
	}
	cn := NewCounterNonce()
	txID := NewTxID()
	plain := []byte("KTP/1 encrypted payload over router edge")

	f1, err := EncryptKTPFrame(key, FrameChunk, FlagFirst|FlagLast, txID, 7, cn, plain)
	if err != nil {
		t.Fatalf("EncryptKTPFrame: %v", err)
	}
	f2, err := EncryptKTPFrame(key, FrameChunk, FlagFirst|FlagLast, txID, 7, cn, plain)
	if err != nil {
		t.Fatalf("EncryptKTPFrame 2: %v", err)
	}
	if bytes.Equal(f1[16:28], f2[16:28]) {
		t.Fatalf("counter nonce reused across frames")
	}

	dec, err := DecryptKTPFrame(key, f1)
	if err != nil {
		t.Fatalf("DecryptKTPFrame: %v", err)
	}
	if dec.Type != FrameChunk || dec.Flags != (FlagFirst|FlagLast) || dec.TxID != txID || dec.ChunkIndex != 7 {
		t.Fatalf("header mismatch: %+v", dec)
	}
	if !bytes.Equal(dec.Plain, plain) {
		t.Fatalf("payload mismatch")
	}

	// Tampering with AAD header byte (flags or chunkIdx) must fail authentication
	tampered := append([]byte(nil), f1...)
	tampered[3] ^= 0x01
	if _, err := DecryptKTPFrame(key, tampered); err == nil {
		t.Fatalf("expected AAD tamper failure on flags byte")
	}
	tampered2 := append([]byte(nil), f1...)
	tampered2[15] ^= 0x01
	if _, err := DecryptKTPFrame(key, tampered2); err == nil {
		t.Fatalf("expected AAD tamper failure on chunkIndex byte")
	}
}

func TestRelayEnvelopeWrapUnwrap(t *testing.T) {
	inner := []byte{KTPMagic, KTPVersion, FrameChunk, 0, 1, 2, 3, 4}
	env := WrapRelayEnvelope("peerB1234", "peerA5678", inner)
	toID, fromID, got, ok := UnwrapRelayEnvelope(env)
	if !ok {
		t.Fatalf("UnwrapRelayEnvelope returned ok=false")
	}
	if toID != "peerB1234" || fromID != "peerA5678" || !bytes.Equal(got, inner) {
		t.Fatalf("envelope mismatch: to=%q from=%q inner=%x", toID, fromID, got)
	}
	if _, _, _, ok := UnwrapRelayEnvelope([]byte{0x99, 1, 'a'}); ok {
		t.Fatalf("expected failure on bad magic byte")
	}
}

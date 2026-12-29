package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEdgePeerFullE2E(t *testing.T) {
	driveDir := t.TempDir()
	inboxDir := filepath.Join(driveDir, "Inbox")
	seedContent := bytes.Repeat([]byte("SEED-DATA-0123456789ABCDEF"), 12000) // ~312 KB (multi-chunk)
	if err := os.WriteFile(filepath.Join(driveDir, "seed.bin"), seedContent, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(driveDir, "empty.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.PublicDir = t.TempDir()
	cfg.EdgePeer.DriveDir = driveDir
	cfg.EdgePeer.InboxDir = inboxDir
	cfg.EdgePeer.DriveWritable = true
	cfg.EdgePeer.Spaces = []string{"TESTEDGE1"}
	cfg.WOLHosts = []WOLHost{{Name: "nas", MAC: "AA:BB:CC:DD:EE:FF", Broadcast: "127.0.0.1", Port: 9}}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/ws?space=TESTEDGE1"
	ws := dialTestWS(t, wsURL)
	defer ws.close()

	priv, pubJWK, err := GenerateECDHKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.sendJSON(map[string]any{
		"type":     "hello",
		"deviceId": "go-e2e-client",
		"name":     "GoTestClient",
		"os":       "Linux",
		"browser":  "GoTest",
		"pubKey":   pubJWK,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Expect welcome containing EdgePeer
	_, rawWelcome, err := ws.readMsg(3 * time.Second)
	if err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	var welcome struct {
		Type  string       `json:"type"`
		Peers []PublicPeer `json:"peers"`
	}
	if err := json.Unmarshal(rawWelcome, &welcome); err != nil || welcome.Type != "welcome" || len(welcome.Peers) != 1 {
		t.Fatalf("unexpected welcome: %s", rawWelcome)
	}
	edgePub := welcome.Peers[0]
	aesKey, _, err := DeriveSession(priv, edgePub.PubKey)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Expect ktp-drive-announce
	_, rawAnn, err := ws.readMsg(3 * time.Second)
	if err != nil {
		t.Fatalf("read announce: %v", err)
	}
	var annSig struct {
		Kind    string `json:"kind"`
		Payload struct {
			Cipher string `json:"cipher"`
		} `json:"payload"`
	}
	_ = json.Unmarshal(rawAnn, &annSig)
	if annSig.Kind != "ktp-drive-announce" {
		t.Fatalf("expected ktp-drive-announce, got %s", rawAnn)
	}
	var ann map[string]any
	if err := DecryptJSON(aesKey, annSig.Payload.Cipher, &ann); err != nil {
		t.Fatal(err)
	}
	if ann["active"] != true || ann["writable"] != true {
		t.Fatalf("unexpected drive announce: %#v", ann)
	}

	sendEncSig := func(kind string, body any) {
		t.Helper()
		c, err := EncryptJSON(aesKey, body)
		if err != nil {
			t.Fatal(err)
		}
		if err := ws.sendJSON(map[string]any{
			"type":    "signal",
			"to":      edgePub.ID,
			"kind":    kind,
			"payload": map[string]any{"cipher": c},
		}); err != nil {
			t.Fatal(err)
		}
	}

	readNextSig := func(wantKind string) json.RawMessage {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			isBin, raw, err := ws.readMsg(time.Until(deadline))
			if err != nil {
				t.Fatalf("waiting for %s: %v", wantKind, err)
			}
			if isBin {
				continue
			}
			var s struct {
				Kind    string          `json:"kind"`
				Payload json.RawMessage `json:"payload"`
			}
			if err := json.Unmarshal(raw, &s); err == nil && s.Kind == wantKind {
				return s.Payload
			}
		}
		t.Fatalf("timed out waiting for %s", wantKind)
		return nil
	}

	// 3. Path traversal rejection on mkdir
	sendEncSig("ktp-drive-mkdir-req", map[string]any{"reqId": "m-bad", "dirPath": "../outside", "name": "evil"})
	var badResEnv struct {
		Cipher string `json:"cipher"`
	}
	_ = json.Unmarshal(readNextSig("ktp-drive-write-res"), &badResEnv)
	var badRes map[string]any
	_ = DecryptJSON(aesKey, badResEnv.Cipher, &badRes)
	if badRes["ok"] != false {
		t.Fatalf("expected path traversal rejection, got %#v", badRes)
	}

	// 4. Valid mkdir
	sendEncSig("ktp-drive-mkdir-req", map[string]any{"reqId": "m-ok", "dirPath": "", "name": "docs"})
	var mkEnv struct {
		Cipher string `json:"cipher"`
	}
	_ = json.Unmarshal(readNextSig("ktp-drive-write-res"), &mkEnv)
	var mkRes map[string]any
	_ = DecryptJSON(aesKey, mkEnv.Cipher, &mkRes)
	if mkRes["ok"] != true || mkRes["path"] != "docs" {
		t.Fatalf("mkdir failed: %#v", mkRes)
	}

	// 5. Out-of-order multi-chunk Drive upload
	uploadData := make([]byte, 300*1024+777)
	_, _ = rand.Read(uploadData)
	sendEncSig("ktp-drive-upload-req", map[string]any{
		"reqId": "u1", "dirPath": "docs", "name": "random.bin", "size": len(uploadData), "mime": "application/octet-stream",
	})
	var upEnv struct {
		Cipher string `json:"cipher"`
	}
	_ = json.Unmarshal(readNextSig("ktp-drive-write-res"), &upEnv)
	var upRes struct {
		OK          bool   `json:"ok"`
		UploadToken string `json:"uploadToken"`
	}
	_ = DecryptJSON(aesKey, upEnv.Cipher, &upRes)
	if !upRes.OK || upRes.UploadToken == "" {
		t.Fatalf("upload approval failed: %+v", upRes)
	}

	chunkSize := 128 * 1024
	totalChunks := uint32((len(uploadData) + chunkSize - 1) / chunkSize)
	txID := NewTxID()
	metaCipher, _ := EncryptJSON(aesKey, map[string]any{
		"name": "random.bin", "size": len(uploadData), "mime": "application/octet-stream",
		"chunkSize": chunkSize, "totalChunks": totalChunks, "driveWriteToken": upRes.UploadToken,
	})
	_ = ws.sendJSON(map[string]any{"type": "signal", "to": edgePub.ID, "kind": "ktp-offer", "payload": map[string]any{"txId": txID, "metaCipher": metaCipher}})
	readNextSig("ktp-accept")

	cn := NewCounterNonce()
	// Send chunks in REVERSE order to prove reorder buffer works!
	for i := int(totalChunks) - 1; i >= 0; i-- {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(uploadData) {
			end = len(uploadData)
		}
		var flags byte
		if i == 0 {
			flags |= FlagFirst
		}
		if i == int(totalChunks)-1 {
			flags |= FlagLast
		}
		frame, err := EncryptKTPFrame(aesKey, FrameChunk, flags, txID, uint32(i), cn, uploadData[start:end])
		if err != nil {
			t.Fatal(err)
		}
		_ = ws.sendBinary(WrapRelayEnvelope(edgePub.ID, "ignored", frame))
	}
	sum := sha256.Sum256(uploadData)
	_ = ws.sendJSON(map[string]any{
		"type": "signal", "to": edgePub.ID, "kind": "ktp-done",
		"payload": map[string]any{"txId": txID, "sha256": hex.EncodeToString(sum[:]), "totalChunks": totalChunks},
	})
	var ver struct {
		OK bool `json:"ok"`
	}
	_ = json.Unmarshal(readNextSig("ktp-verified"), &ver)
	if !ver.OK {
		t.Fatalf("upload verification failed")
	}
	readNextSig("ktp-drive-write-done")
	diskBytes, err := os.ReadFile(filepath.Join(driveDir, "docs", "random.bin"))
	if err != nil || !bytes.Equal(diskBytes, uploadData) {
		t.Fatalf("uploaded file mismatch on disk: err=%v len=%d", err, len(diskBytes))
	}

	// 6. Download 0-byte file
	sendEncSig("ktp-drive-fetch-req", map[string]any{"path": "empty.txt"})
	var eOffer struct {
		TxID string `json:"txId"`
	}
	_ = json.Unmarshal(readNextSig("ktp-offer"), &eOffer)
	_ = ws.sendJSON(map[string]any{"type": "signal", "to": edgePub.ID, "kind": "ktp-accept", "payload": map[string]any{"txId": eOffer.TxID, "resumeFrom": 0}})
	isBin, binEnv, err := ws.readMsg(3 * time.Second)
	if err != nil || !isBin {
		t.Fatalf("expected binary chunk for empty file: bin=%v err=%v", isBin, err)
	}
	_, _, inner, ok := UnwrapRelayEnvelope(binEnv)
	if !ok {
		t.Fatal("bad relay envelope")
	}
	fr, err := DecryptKTPFrame(aesKey, inner)
	if err != nil || len(fr.Plain) != 0 {
		t.Fatalf("expected 0-byte plain chunk: len=%d err=%v", len(fr.Plain), err)
	}
	var eDone struct {
		SHA256 string `json:"sha256"`
	}
	_ = json.Unmarshal(readNextSig("ktp-done"), &eDone)
	emptySum := sha256.Sum256(nil)
	if eDone.SHA256 != hex.EncodeToString(emptySum[:]) {
		t.Fatalf("empty file hash mismatch: %s", eDone.SHA256)
	}
	_ = ws.sendJSON(map[string]any{"type": "signal", "to": edgePub.ID, "kind": "ktp-verified", "payload": map[string]any{"txId": eOffer.TxID, "ok": true}})

	// 7. /status text command
	sendEncSig("ktp-text", map[string]any{"text": "/status"})
	var stEnv struct {
		Cipher string `json:"cipher"`
	}
	_ = json.Unmarshal(readNextSig("ktp-text"), &stEnv)
	var stMsg struct {
		Text string `json:"text"`
	}
	_ = DecryptJSON(aesKey, stEnv.Cipher, &stMsg)
	if !strings.Contains(stMsg.Text, "Kwikr Edge") || !strings.Contains(stMsg.Text, "nas") {
		t.Fatalf("unexpected /status reply: %q", stMsg.Text)
	}

	// 8. Verify seed.bin download with SHA-256
	sendEncSig("ktp-drive-fetch-req", map[string]any{"path": "seed.bin"})
	var sOffer struct {
		TxID string `json:"txId"`
	}
	_ = json.Unmarshal(readNextSig("ktp-offer"), &sOffer)
	_ = ws.sendJSON(map[string]any{"type": "signal", "to": edgePub.ID, "kind": "ktp-accept", "payload": map[string]any{"txId": sOffer.TxID, "resumeFrom": 0}})
	var gotBuf bytes.Buffer
	gotChunks := map[uint32][]byte{}
	var doneHash string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		isBin, raw, err := ws.readMsg(time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if isBin {
			_, _, inner, ok := UnwrapRelayEnvelope(raw)
			if !ok {
				continue
			}
			fr, err := DecryptKTPFrame(aesKey, inner)
			if err != nil {
				t.Fatal(err)
			}
			gotChunks[fr.ChunkIndex] = fr.Plain
			continue
		}
		var sig struct {
			Kind    string          `json:"kind"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(raw, &sig) == nil && sig.Kind == "ktp-done" {
			var d struct {
				SHA256 string `json:"sha256"`
			}
			_ = json.Unmarshal(sig.Payload, &d)
			doneHash = d.SHA256
			break
		}
	}
	for i := uint32(0); i < uint32(len(gotChunks)); i++ {
		gotBuf.Write(gotChunks[i])
	}
	if !bytes.Equal(gotBuf.Bytes(), seedContent) {
		t.Fatalf("seed.bin content mismatch: got %d want %d", gotBuf.Len(), len(seedContent))
	}
	wantSeedSum := sha256.Sum256(seedContent)
	if doneHash != hex.EncodeToString(wantSeedSum[:]) {
		t.Fatalf("seed.bin hash mismatch: got %s want %s", doneHash, hex.EncodeToString(wantSeedSum[:]))
	}
}

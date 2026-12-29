package main

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"mime"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	edgePeerID       = "edge000000000001"
	edgeChunkSize    = 128 * 1024
	edgeDefaultCwnd  = 32
	edgeAckEvery     = 8
	maxReorderBuffer = 64
	uploadTokenTTL   = 5 * time.Minute
	partFilePrefix   = ".kwikr-part-"
)

type peerSession struct {
	roomName string
	peerID   string
	peerName string
	aesKey   []byte
	sas      string
	pubKey   map[string]any
}

type uploadApproval struct {
	token     string
	roomName  string
	peerID    string
	dirPath   string
	name      string
	size      int64
	expiresAt time.Time
}

type outgoingTransfer struct {
	txID        string
	roomName    string
	peerID      string
	filePath    string
	name        string
	size        int64
	mimeType    string
	chunkSize   int
	totalChunks uint32
	drivePath   string
	isPreview   bool

	mu        sync.Mutex
	acked     uint32
	cancelled bool
	started   bool
	ackCh     chan struct{}
	cancelCh  chan struct{}
}

type incomingTransfer struct {
	txID        string
	roomName    string
	peerID      string
	peerName    string
	name        string
	size        int64
	mimeType    string
	chunkSize   int
	totalChunks uint32

	driveWrite *uploadApproval
	targetDir  string
	partPath   string
	file       *os.File
	hasher     hash.Hash

	expectedIdx  uint32
	recvBytes    int64
	reorderBuf   map[uint32][]byte
	doneReceived bool
	senderSHA256 string
	finalized    bool
	cancelled    bool

	mu sync.Mutex
}

// EdgePeer is an in-process always-on headless KTP/1 E2EE node exposing
// LAN Drive, Drop-to-Home Inbox, node status, and Wake-on-LAN commands.
type EdgePeer struct {
	cfg       *Config
	hub       *Hub
	startedAt time.Time
	privKey   *ecdh.PrivateKey
	pubJWK    map[string]any
	nonce     *CounterNonce

	mu        sync.Mutex
	sessions  map[string]*peerSession      // roomName + ":" + peerID
	approvals map[string]*uploadApproval   // token
	outgoing  map[string]*outgoingTransfer // txID
	incoming  map[string]*incomingTransfer // txID
}

// NewEdgePeer creates and initializes an EdgePeer with a fresh ephemeral P-256 identity.
func NewEdgePeer(cfg *Config, hub *Hub) (*EdgePeer, error) {
	priv, jwk, err := GenerateECDHKey()
	if err != nil {
		return nil, err
	}
	if cfg.EdgePeer.DriveDir != "" {
		if err := os.MkdirAll(cfg.EdgePeer.DriveDir, 0o755); err != nil {
			return nil, fmt.Errorf("create driveDir %q: %w", cfg.EdgePeer.DriveDir, err)
		}
	}
	if cfg.EdgePeer.InboxDir != "" {
		if err := os.MkdirAll(cfg.EdgePeer.InboxDir, 0o755); err != nil {
			return nil, fmt.Errorf("create inboxDir %q: %w", cfg.EdgePeer.InboxDir, err)
		}
	}
	return &EdgePeer{
		cfg:       cfg,
		hub:       hub,
		startedAt: time.Now(),
		privKey:   priv,
		pubJWK:    jwk,
		nonce:     NewCounterNonce(),
		sessions:  make(map[string]*peerSession),
		approvals: make(map[string]*uploadApproval),
		outgoing:  make(map[string]*outgoingTransfer),
		incoming:  make(map[string]*incomingTransfer),
	}, nil
}

// PublicInfo returns the public peer descriptor announced in rooms.
func (ep *EdgePeer) PublicInfo() PublicPeer {
	return PublicPeer{
		ID:       edgePeerID,
		DeviceID: ep.cfg.EdgePeer.DeviceID,
		Name:     ep.cfg.EdgePeer.Name,
		OS:       "OpenWrt",
		Browser:  "Kwikr Edge",
		PubKey:   ep.pubJWK,
	}
}

// Cleanup removes any orphaned partial upload files on shutdown.
func (ep *EdgePeer) Cleanup() {
	ep.mu.Lock()
	for id, out := range ep.outgoing {
		out.mu.Lock()
		if !out.cancelled {
			out.cancelled = true
			close(out.cancelCh)
		}
		out.mu.Unlock()
		delete(ep.outgoing, id)
	}
	for id, inc := range ep.incoming {
		inc.mu.Lock()
		inc.cancelled = true
		if inc.file != nil {
			_ = inc.file.Close()
			inc.file = nil
		}
		if inc.partPath != "" {
			_ = os.Remove(inc.partPath)
		}
		inc.mu.Unlock()
		delete(ep.incoming, id)
	}
	ep.mu.Unlock()
}

func sessionKey(roomName, peerID string) string {
	return roomName + ":" + peerID
}

func (ep *EdgePeer) getOrCreateSession(roomName, peerID string, peerInfo *PublicPeer) (*peerSession, error) {
	sk := sessionKey(roomName, peerID)
	ep.mu.Lock()
	sess, ok := ep.sessions[sk]
	ep.mu.Unlock()
	if ok && (peerInfo == nil || peerInfo.PubKey == nil) {
		return sess, nil
	}
	if peerInfo == nil || peerInfo.PubKey == nil {
		for _, p := range ep.hub.ListPeers(roomName, edgePeerID) {
			if p.ID == peerID {
				cp := p
				peerInfo = &cp
				break
			}
		}
	}
	if peerInfo == nil || peerInfo.PubKey == nil {
		if ok {
			return sess, nil
		}
		return nil, errors.New("peer public key unavailable")
	}
	if ok && pubKeysEqual(sess.pubKey, peerInfo.PubKey) {
		if peerInfo.Name != "" {
			sess.peerName = peerInfo.Name
		}
		return sess, nil
	}
	aesKey, sas, err := DeriveSession(ep.privKey, peerInfo.PubKey)
	if err != nil {
		return nil, err
	}
	newSess := &peerSession{
		roomName: roomName,
		peerID:   peerID,
		peerName: peerInfo.Name,
		aesKey:   aesKey,
		sas:      sas,
		pubKey:   peerInfo.PubKey,
	}
	ep.mu.Lock()
	ep.sessions[sk] = newSess
	ep.mu.Unlock()
	return newSess, nil
}

func pubKeysEqual(a, b map[string]any) bool {
	if a == nil || b == nil {
		return false
	}
	ax, _ := a["x"].(string)
	ay, _ := a["y"].(string)
	bx, _ := b["x"].(string)
	by, _ := b["y"].(string)
	return ax != "" && ax == bx && ay == by
}

func (ep *EdgePeer) sendEncryptedSignal(sess *peerSession, kind string, obj any) {
	cipher, err := EncryptJSON(sess.aesKey, obj)
	if err != nil {
		return
	}
	ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, kind, map[string]any{
		"cipher": cipher,
	})
}

func (ep *EdgePeer) sendText(sess *peerSession, text string) {
	ep.sendEncryptedSignal(sess, "ktp-text", map[string]any{
		"text":        text,
		"ts":          time.Now().UnixMilli(),
		"isClipboard": false,
		"burnSec":     0,
	})
}

// OnPeerJoin derives the peer session and announces LAN Drive availability.
// A brief async delay prevents racing ahead of a browser's async WebCrypto ECDH
// derivation in its `welcome` handler (which drops early encrypted signals).
func (ep *EdgePeer) OnPeerJoin(roomName string, peer PublicPeer) {
	if peer.ID == edgePeerID || peer.PubKey == nil {
		return
	}
	sess, err := ep.getOrCreateSession(roomName, peer.ID, &peer)
	if err != nil {
		return
	}
	sk := sessionKey(roomName, peer.ID)
	go func() {
		time.Sleep(180 * time.Millisecond)
		ep.mu.Lock()
		cur := ep.sessions[sk]
		ep.mu.Unlock()
		if cur == sess {
			ep.announceDrive(sess)
		}
	}()
}

// OnPeerLeave cleans up session and pending transfers for the departed peer.
func (ep *EdgePeer) OnPeerLeave(roomName, peerID string) {
	sk := sessionKey(roomName, peerID)
	ep.mu.Lock()
	delete(ep.sessions, sk)
	for tok, ap := range ep.approvals {
		if ap.roomName == roomName && ap.peerID == peerID {
			delete(ep.approvals, tok)
		}
	}
	for id, out := range ep.outgoing {
		if out.roomName == roomName && out.peerID == peerID {
			out.mu.Lock()
			if !out.cancelled {
				out.cancelled = true
				close(out.cancelCh)
			}
			out.mu.Unlock()
			delete(ep.outgoing, id)
		}
	}
	for id, inc := range ep.incoming {
		if inc.roomName == roomName && inc.peerID == peerID {
			inc.mu.Lock()
			inc.cancelled = true
			if inc.file != nil {
				_ = inc.file.Close()
				inc.file = nil
			}
			if inc.partPath != "" {
				_ = os.Remove(inc.partPath)
			}
			inc.mu.Unlock()
			delete(ep.incoming, id)
		}
	}
	ep.mu.Unlock()
}

func (ep *EdgePeer) driveStats() (fileCount int, totalSize int64) {
	root := ep.cfg.EdgePeer.DriveDir
	if root == "" {
		return 0, 0
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), partFilePrefix) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		fileCount++
		totalSize += info.Size()
		return nil
	})
	return fileCount, totalSize
}

func (ep *EdgePeer) announceDrive(sess *peerSession) {
	if ep.cfg.EdgePeer.DriveDir == "" {
		ep.sendEncryptedSignal(sess, "ktp-drive-announce", map[string]any{"active": false})
		return
	}
	count, total := ep.driveStats()
	ep.sendEncryptedSignal(sess, "ktp-drive-announce", map[string]any{
		"active":           true,
		"rootName":         ep.cfg.EdgePeer.DriveName,
		"fileCount":        count,
		"totalSize":        total,
		"writable":         ep.cfg.EdgePeer.DriveWritable,
		"allowDirectWrite": ep.cfg.EdgePeer.DriveWritable,
	})
}

func (ep *EdgePeer) reannounceAll() {
	if ep.cfg.EdgePeer.DriveDir == "" {
		return
	}
	count, total := ep.driveStats()
	payload := map[string]any{
		"active":           true,
		"rootName":         ep.cfg.EdgePeer.DriveName,
		"fileCount":        count,
		"totalSize":        total,
		"writable":         ep.cfg.EdgePeer.DriveWritable,
		"allowDirectWrite": ep.cfg.EdgePeer.DriveWritable,
	}
	ep.mu.Lock()
	list := make([]*peerSession, 0, len(ep.sessions))
	for _, s := range ep.sessions {
		list = append(list, s)
	}
	ep.mu.Unlock()
	for _, s := range list {
		ep.sendEncryptedSignal(s, "ktp-drive-announce", payload)
	}
}

// OnSignal dispatches incoming signaling messages targeted at EdgePeer.
func (ep *EdgePeer) OnSignal(roomName, fromID, kind string, payload json.RawMessage) {
	sess, err := ep.getOrCreateSession(roomName, fromID, nil)
	if err != nil {
		return
	}
	switch kind {
	case "ktp-text":
		ep.handleText(sess, payload)
	case "ktp-drive-list-req":
		ep.handleDriveListReq(sess, payload)
	case "ktp-drive-mkdir-req":
		ep.handleDriveMkdirReq(sess, payload)
	case "ktp-drive-upload-req":
		ep.handleDriveUploadReq(sess, payload)
	case "ktp-drive-fetch-req":
		ep.handleDriveFetchReq(sess, payload)
	case "ktp-offer":
		ep.handleOffer(sess, payload)
	case "ktp-accept":
		ep.handleAccept(sess, payload)
	case "ktp-ack":
		ep.handleAck(sess, payload)
	case "ktp-done":
		ep.handleDone(sess, payload)
	case "ktp-verified":
		ep.handleVerified(sess, payload)
	case "ktp-cancel":
		ep.handleCancel(sess, payload)
	}
}

func (ep *EdgePeer) handleText(sess *peerSession, raw json.RawMessage) {
	var env struct {
		Cipher string `json:"cipher"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Cipher == "" {
		return
	}
	var msg struct {
		Text string `json:"text"`
	}
	if err := DecryptJSON(sess.aesKey, env.Cipher, &msg); err != nil {
		return
	}
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}
	if strings.EqualFold(text, "/status") {
		rooms, peers := ep.hub.Stats()
		files, total := ep.driveStats()
		wolNames := make([]string, 0, len(ep.cfg.WOLHosts))
		for _, h := range ep.cfg.WOLHosts {
			wolNames = append(wolNames, h.Name)
		}
		reply := fmt.Sprintf(
			"Node: %s\nUptime: %s\nRooms: %d | Connected peers: %d\nDrive: %s (%d files, %s, writable=%v)\nInbox: %v\nWOL hosts: %s",
			ep.cfg.EdgePeer.Name,
			time.Since(ep.startedAt).Round(time.Second),
			rooms, peers,
			ep.cfg.EdgePeer.DriveName, files, formatBytes(total), ep.cfg.EdgePeer.DriveWritable,
			ep.cfg.EdgePeer.InboxDir != "",
			strings.Join(wolNames, ", "),
		)
		ep.sendText(sess, reply)
		return
	}
	if strings.HasPrefix(strings.ToLower(text), "/wol ") {
		arg := strings.TrimSpace(text[5:])
		if h, ok := ResolveWOLHost(ep.cfg.WOLHosts, arg); ok {
			if err := SendWOL(h.MAC, h.Broadcast, h.Port); err != nil {
				ep.sendText(sess, fmt.Sprintf("WOL failed for %s: %v", h.Name, err))
			} else {
				ep.sendText(sess, fmt.Sprintf("WOL magic packet sent to %s (%s)", h.Name, h.MAC))
			}
			return
		}
		if _, err := ParseMAC(arg); err == nil {
			if err := SendWOL(arg, "255.255.255.255", 9); err != nil {
				ep.sendText(sess, fmt.Sprintf("WOL failed: %v", err))
			} else {
				ep.sendText(sess, fmt.Sprintf("WOL magic packet sent to %s", arg))
			}
			return
		}
		ep.sendText(sess, fmt.Sprintf("Unknown WOL host or MAC: %s", arg))
		return
	}

	if ep.cfg.EdgePeer.InboxDir == "" {
		ep.sendText(sess, "Inbox is disabled on this edge node.")
		return
	}
	if err := os.MkdirAll(ep.cfg.EdgePeer.InboxDir, 0o755); err != nil {
		ep.sendText(sess, fmt.Sprintf("Failed to prepare Inbox: %v", err))
		return
	}
	noteName := fmt.Sprintf("note-%s.txt", time.Now().Format("20060102-150405"))
	dest := uniqueDestPath(ep.cfg.EdgePeer.InboxDir, noteName)
	if err := os.WriteFile(dest, []byte(msg.Text+"\n"), 0o644); err != nil {
		ep.sendText(sess, fmt.Sprintf("Failed to save note: %v", err))
		return
	}
	ep.sendText(sess, fmt.Sprintf("Saved to Inbox: %s", filepath.Base(dest)))
	if ep.inboxInsideDrive() {
		ep.reannounceAll()
	}
}

func (ep *EdgePeer) inboxInsideDrive() bool {
	if ep.cfg.EdgePeer.DriveDir == "" || ep.cfg.EdgePeer.InboxDir == "" {
		return false
	}
	rel, err := filepath.Rel(ep.cfg.EdgePeer.DriveDir, ep.cfg.EdgePeer.InboxDir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (ep *EdgePeer) handleDriveListReq(sess *peerSession, raw json.RawMessage) {
	var env struct {
		Cipher string `json:"cipher"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Cipher == "" {
		return
	}
	var req struct {
		ReqID   string `json:"reqId"`
		DirPath string `json:"dirPath"`
	}
	if err := DecryptJSON(sess.aesKey, env.Cipher, &req); err != nil || req.ReqID == "" {
		return
	}
	type driveEntry struct {
		Name  string `json:"name"`
		Path  string `json:"path"`
		IsDir bool   `json:"isDir"`
		Size  int64  `json:"size"`
		Type  string `json:"type"`
		Mtime int64  `json:"mtime"`
	}
	entries := make([]driveEntry, 0)
	cleanRel, err := sanitizeRelPath(req.DirPath)
	if err == nil && ep.cfg.EdgePeer.DriveDir != "" {
		if absDir, err := safeJoin(ep.cfg.EdgePeer.DriveDir, cleanRel); err == nil {
			if dirItems, err := os.ReadDir(absDir); err == nil {
				for _, item := range dirItems {
					if strings.HasPrefix(item.Name(), partFilePrefix) {
						continue
					}
					info, err := item.Info()
					if err != nil {
						continue
					}
					relPath := item.Name()
					if cleanRel != "" {
						relPath = cleanRel + "/" + item.Name()
					}
					isDir := item.IsDir()
					t := "dir"
					size := int64(0)
					if !isDir {
						size = info.Size()
						t = detectMIME(item.Name())
					}
					entries = append(entries, driveEntry{
						Name:  item.Name(),
						Path:  relPath,
						IsDir: isDir,
						Size:  size,
						Type:  t,
						Mtime: info.ModTime().UnixMilli(),
					})
				}
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	ep.sendEncryptedSignal(sess, "ktp-drive-list-res", map[string]any{
		"reqId":    req.ReqID,
		"dirPath":  cleanRel,
		"rootName": ep.cfg.EdgePeer.DriveName,
		"entries":  entries,
	})
}

func (ep *EdgePeer) handleDriveMkdirReq(sess *peerSession, raw json.RawMessage) {
	var env struct {
		Cipher string `json:"cipher"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Cipher == "" {
		return
	}
	var req struct {
		ReqID   string `json:"reqId"`
		DirPath string `json:"dirPath"`
		Name    string `json:"name"`
	}
	if err := DecryptJSON(sess.aesKey, env.Cipher, &req); err != nil || req.ReqID == "" {
		return
	}
	reply := func(body map[string]any) {
		body["reqId"] = req.ReqID
		ep.sendEncryptedSignal(sess, "ktp-drive-write-res", body)
	}
	if ep.cfg.EdgePeer.DriveDir == "" || !ep.cfg.EdgePeer.DriveWritable {
		reply(map[string]any{"ok": false, "reason": "readonly"})
		return
	}
	safeDir, err := sanitizeRelPath(req.DirPath)
	safeName, ok := sanitizeSegment(req.Name)
	if err != nil || !ok {
		reply(map[string]any{"ok": false, "reason": "invalid-path"})
		return
	}
	relPath := safeName
	if safeDir != "" {
		relPath = safeDir + "/" + safeName
	}
	absTarget, err := safeJoin(ep.cfg.EdgePeer.DriveDir, relPath)
	if err != nil {
		reply(map[string]any{"ok": false, "reason": "invalid-path"})
		return
	}
	if err := os.MkdirAll(absTarget, 0o755); err != nil {
		reply(map[string]any{"ok": false, "reason": err.Error()})
		return
	}
	reply(map[string]any{"ok": true, "path": relPath})
	ep.reannounceAll()
}

func (ep *EdgePeer) handleDriveUploadReq(sess *peerSession, raw json.RawMessage) {
	var env struct {
		Cipher string `json:"cipher"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Cipher == "" {
		return
	}
	var req struct {
		ReqID   string `json:"reqId"`
		DirPath string `json:"dirPath"`
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		Mime    string `json:"mime"`
	}
	if err := DecryptJSON(sess.aesKey, env.Cipher, &req); err != nil || req.ReqID == "" {
		return
	}
	reply := func(body map[string]any) {
		body["reqId"] = req.ReqID
		ep.sendEncryptedSignal(sess, "ktp-drive-write-res", body)
	}
	if ep.cfg.EdgePeer.DriveDir == "" || !ep.cfg.EdgePeer.DriveWritable {
		reply(map[string]any{"ok": false, "reason": "readonly"})
		return
	}
	if req.Size < 0 || req.Size > ep.cfg.EdgePeer.MaxUploadBytes {
		reply(map[string]any{"ok": false, "reason": "file-too-large"})
		return
	}
	safeDir, err := sanitizeRelPath(req.DirPath)
	safeName, ok := sanitizeSegment(req.Name)
	if err != nil || !ok {
		reply(map[string]any{"ok": false, "reason": "invalid-path"})
		return
	}
	relPath := safeName
	if safeDir != "" {
		relPath = safeDir + "/" + safeName
	}
	if _, err := safeJoin(ep.cfg.EdgePeer.DriveDir, relPath); err != nil {
		reply(map[string]any{"ok": false, "reason": "invalid-path"})
		return
	}
	token := NewTxID()
	ep.mu.Lock()
	ep.purgeExpiredApprovalsLocked()
	ep.approvals[token] = &uploadApproval{
		token:     token,
		roomName:  sess.roomName,
		peerID:    sess.peerID,
		dirPath:   safeDir,
		name:      safeName,
		size:      req.Size,
		expiresAt: time.Now().Add(uploadTokenTTL),
	}
	ep.mu.Unlock()
	reply(map[string]any{"ok": true, "uploadToken": token})
}

func (ep *EdgePeer) purgeExpiredApprovalsLocked() {
	now := time.Now()
	for tok, ap := range ep.approvals {
		if now.After(ap.expiresAt) {
			delete(ep.approvals, tok)
		}
	}
}

func (ep *EdgePeer) handleDriveFetchReq(sess *peerSession, raw json.RawMessage) {
	var env struct {
		Cipher string `json:"cipher"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Cipher == "" {
		return
	}
	var req struct {
		Path    string `json:"path"`
		Preview bool   `json:"preview"`
	}
	if err := DecryptJSON(sess.aesKey, env.Cipher, &req); err != nil || req.Path == "" {
		return
	}
	if ep.cfg.EdgePeer.DriveDir == "" {
		return
	}
	safeRel, err := sanitizeRelPath(req.Path)
	if err != nil || safeRel == "" {
		return
	}
	absPath, err := safeJoin(ep.cfg.EdgePeer.DriveDir, safeRel)
	if err != nil {
		return
	}
	info, err := os.Stat(absPath)
	if err != nil || info.IsDir() {
		return
	}

	txID := NewTxID()
	totalChunks := uint32(1)
	if info.Size() > 0 {
		totalChunks = uint32((info.Size() + edgeChunkSize - 1) / edgeChunkSize)
	}
	mimeType := detectMIME(info.Name())
	metaCipher, err := EncryptJSON(sess.aesKey, map[string]any{
		"name":        info.Name(),
		"size":        info.Size(),
		"mime":        mimeType,
		"chunkSize":   edgeChunkSize,
		"totalChunks": totalChunks,
		"isClipboard": false,
		"isFolder":    false,
		"drivePath":   safeRel,
		"isPreview":   req.Preview,
	})
	if err != nil {
		return
	}
	tx := &outgoingTransfer{
		txID:        txID,
		roomName:    sess.roomName,
		peerID:      sess.peerID,
		filePath:    absPath,
		name:        info.Name(),
		size:        info.Size(),
		mimeType:    mimeType,
		chunkSize:   edgeChunkSize,
		totalChunks: totalChunks,
		drivePath:   safeRel,
		isPreview:   req.Preview,
		ackCh:       make(chan struct{}, 1),
		cancelCh:    make(chan struct{}),
	}
	ep.mu.Lock()
	ep.outgoing[txID] = tx
	ep.mu.Unlock()

	ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-offer", map[string]any{
		"txId":       txID,
		"metaCipher": metaCipher,
	})
}

func (ep *EdgePeer) handleAccept(sess *peerSession, raw json.RawMessage) {
	var msg struct {
		TxID       string `json:"txId"`
		ResumeFrom uint32 `json:"resumeFrom"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil || msg.TxID == "" {
		return
	}
	ep.mu.Lock()
	tx := ep.outgoing[msg.TxID]
	ep.mu.Unlock()
	if tx == nil || tx.roomName != sess.roomName || tx.peerID != sess.peerID {
		return
	}
	tx.mu.Lock()
	if tx.started || tx.cancelled {
		tx.mu.Unlock()
		return
	}
	tx.started = true
	start := msg.ResumeFrom
	if start >= tx.totalChunks {
		start = tx.totalChunks - 1
	}
	tx.acked = start
	tx.mu.Unlock()

	go ep.pumpOutgoing(sess, tx, start)
}

func (ep *EdgePeer) pumpOutgoing(sess *peerSession, tx *outgoingTransfer, resumeFrom uint32) {
	f, err := os.Open(tx.filePath)
	if err != nil {
		ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-cancel", map[string]any{"txId": tx.txID})
		ep.deleteOutgoing(tx.txID)
		return
	}
	defer f.Close()

	hasher := sha256.New()
	if resumeFrom > 0 {
		prefixBytes := int64(resumeFrom) * int64(tx.chunkSize)
		if _, err := io.CopyN(hasher, f, prefixBytes); err != nil && !errors.Is(err, io.EOF) {
			ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-cancel", map[string]any{"txId": tx.txID})
			ep.deleteOutgoing(tx.txID)
			return
		}
	}

	buf := make([]byte, tx.chunkSize)
	for idx := resumeFrom; idx < tx.totalChunks; idx++ {
		for {
			tx.mu.Lock()
			cancelled := tx.cancelled
			acked := tx.acked
			tx.mu.Unlock()
			if cancelled {
				return
			}
			if idx-acked < edgeDefaultCwnd {
				break
			}
			select {
			case <-tx.ackCh:
			case <-tx.cancelCh:
				return
			case <-time.After(250 * time.Millisecond):
			}
		}

		var plain []byte
		if tx.size > 0 {
			n, rerr := io.ReadFull(f, buf)
			if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
				ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-cancel", map[string]any{"txId": tx.txID})
				ep.deleteOutgoing(tx.txID)
				return
			}
			plain = buf[:n]
			_, _ = hasher.Write(plain)
		} else {
			plain = nil
		}

		var flags byte
		if idx == 0 {
			flags |= FlagFirst
		}
		if idx == tx.totalChunks-1 {
			flags |= FlagLast
		}
		frame, err := EncryptKTPFrame(sess.aesKey, FrameChunk, flags, tx.txID, idx, ep.nonce, plain)
		if err != nil {
			ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-cancel", map[string]any{"txId": tx.txID})
			ep.deleteOutgoing(tx.txID)
			return
		}
		if !ep.hub.SendBinaryFrom(sess.roomName, edgePeerID, sess.peerID, frame) {
			ep.deleteOutgoing(tx.txID)
			return
		}
	}

	tx.mu.Lock()
	cancelled := tx.cancelled
	tx.mu.Unlock()
	if cancelled {
		return
	}
	ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-done", map[string]any{
		"txId":        tx.txID,
		"sha256":      hex.EncodeToString(hasher.Sum(nil)),
		"totalChunks": tx.totalChunks,
	})
}

func (ep *EdgePeer) handleAck(sess *peerSession, raw json.RawMessage) {
	var msg struct {
		TxID    string `json:"txId"`
		NextIdx uint32 `json:"nextIdx"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil || msg.TxID == "" {
		return
	}
	ep.mu.Lock()
	tx := ep.outgoing[msg.TxID]
	ep.mu.Unlock()
	if tx == nil || tx.roomName != sess.roomName || tx.peerID != sess.peerID {
		return
	}
	tx.mu.Lock()
	if msg.NextIdx > tx.acked {
		tx.acked = msg.NextIdx
	}
	tx.mu.Unlock()
	select {
	case tx.ackCh <- struct{}{}:
	default:
	}
}

func (ep *EdgePeer) handleVerified(sess *peerSession, raw json.RawMessage) {
	var msg struct {
		TxID string `json:"txId"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil || msg.TxID == "" {
		return
	}
	ep.deleteOutgoing(msg.TxID)
}

func (ep *EdgePeer) deleteOutgoing(txID string) {
	ep.mu.Lock()
	delete(ep.outgoing, txID)
	ep.mu.Unlock()
}

func (ep *EdgePeer) handleOffer(sess *peerSession, raw json.RawMessage) {
	var msg struct {
		TxID       string `json:"txId"`
		MetaCipher string `json:"metaCipher"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil || msg.TxID == "" || msg.MetaCipher == "" {
		return
	}
	var meta struct {
		Name            string `json:"name"`
		Size            int64  `json:"size"`
		Mime            string `json:"mime"`
		ChunkSize       int    `json:"chunkSize"`
		TotalChunks     uint32 `json:"totalChunks"`
		DriveWriteToken string `json:"driveWriteToken"`
	}
	if err := DecryptJSON(sess.aesKey, msg.MetaCipher, &meta); err != nil {
		return
	}
	if meta.Size < 0 || meta.Size > ep.cfg.EdgePeer.MaxUploadBytes {
		ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-reject", map[string]any{
			"txId":   msg.TxID,
			"reason": "file-too-large",
		})
		return
	}
	if meta.TotalChunks == 0 {
		meta.TotalChunks = 1
	}

	var dw *uploadApproval
	var targetDir string
	var safeName string
	if meta.DriveWriteToken != "" {
		ep.mu.Lock()
		ep.purgeExpiredApprovalsLocked()
		ap := ep.approvals[meta.DriveWriteToken]
		if ap != nil && ap.roomName == sess.roomName && ap.peerID == sess.peerID {
			delete(ep.approvals, meta.DriveWriteToken)
			dw = ap
		}
		ep.mu.Unlock()
		if dw == nil || ep.cfg.EdgePeer.DriveDir == "" || !ep.cfg.EdgePeer.DriveWritable {
			ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-reject", map[string]any{
				"txId":   msg.TxID,
				"reason": "unauthorized-write",
			})
			return
		}
		dirAbs, err := safeJoin(ep.cfg.EdgePeer.DriveDir, dw.dirPath)
		if err != nil {
			ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-reject", map[string]any{
				"txId":   msg.TxID,
				"reason": "invalid-path",
			})
			return
		}
		targetDir = dirAbs
		safeName = dw.name
	} else {
		if !ep.cfg.EdgePeer.AutoAcceptInbox || ep.cfg.EdgePeer.InboxDir == "" {
			ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-reject", map[string]any{
				"txId":   msg.TxID,
				"reason": "inbox-disabled",
			})
			return
		}
		seg, ok := sanitizeSegment(meta.Name)
		if !ok {
			seg = fmt.Sprintf("drop-%s.bin", msg.TxID[:8])
		}
		targetDir = ep.cfg.EdgePeer.InboxDir
		safeName = seg
	}

	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-reject", map[string]any{
			"txId":   msg.TxID,
			"reason": "mkdir-error",
		})
		return
	}
	partPath := filepath.Join(targetDir, partFilePrefix+msg.TxID)
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-reject", map[string]any{
			"txId":   msg.TxID,
			"reason": "open-error",
		})
		return
	}

	tx := &incomingTransfer{
		txID:        msg.TxID,
		roomName:    sess.roomName,
		peerID:      sess.peerID,
		peerName:    sess.peerName,
		name:        safeName,
		size:        meta.Size,
		mimeType:    meta.Mime,
		chunkSize:   meta.ChunkSize,
		totalChunks: meta.TotalChunks,
		driveWrite:  dw,
		targetDir:   targetDir,
		partPath:    partPath,
		file:        f,
		hasher:      sha256.New(),
		reorderBuf:  make(map[uint32][]byte),
	}
	ep.mu.Lock()
	ep.incoming[tx.txID] = tx
	ep.mu.Unlock()

	ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-accept", map[string]any{
		"txId":       tx.txID,
		"resumeFrom": 0,
	})
}

// OnBinary decrypts incoming KTP/1 binary frames from peers and streams chunks to disk.
func (ep *EdgePeer) OnBinary(roomName, fromID string, inner []byte) {
	sess, err := ep.getOrCreateSession(roomName, fromID, nil)
	if err != nil {
		return
	}
	frame, err := DecryptKTPFrame(sess.aesKey, inner)
	if err != nil {
		return
	}
	if frame.Type != FrameChunk {
		return
	}

	ep.mu.Lock()
	tx := ep.incoming[frame.TxID]
	ep.mu.Unlock()
	if tx == nil || tx.roomName != roomName || tx.peerID != fromID {
		return
	}

	tx.mu.Lock()
	if tx.cancelled || tx.finalized {
		tx.mu.Unlock()
		return
	}
	if frame.ChunkIndex < tx.expectedIdx {
		tx.mu.Unlock()
		return
	}
	if _, exists := tx.reorderBuf[frame.ChunkIndex]; !exists {
		if frame.ChunkIndex != tx.expectedIdx && len(tx.reorderBuf) >= maxReorderBuffer {
			tx.mu.Unlock()
			return
		}
		tx.reorderBuf[frame.ChunkIndex] = frame.Plain
	}

	drainedAny := false
	sawLast := false
	var writeErr error
	for {
		part, ok := tx.reorderBuf[tx.expectedIdx]
		if !ok {
			break
		}
		delete(tx.reorderBuf, tx.expectedIdx)
		if len(part) > 0 {
			if _, err := tx.file.Write(part); err != nil {
				writeErr = err
				break
			}
			_, _ = tx.hasher.Write(part)
			tx.recvBytes += int64(len(part))
		}
		tx.expectedIdx++
		drainedAny = true
		if tx.expectedIdx >= tx.totalChunks {
			sawLast = true
		}
	}
	expected := tx.expectedIdx
	sendAck := drainedAny && (sawLast || expected%edgeAckEvery == 0 || (frame.Flags&FlagLast) != 0)
	tx.mu.Unlock()

	if writeErr != nil {
		ep.abortIncoming(sess, tx, "write-error")
		return
	}
	if sendAck {
		ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-ack", map[string]any{
			"txId":    tx.txID,
			"nextIdx": expected,
		})
	}
	ep.tryFinalizeIncoming(sess, tx)
}

func (ep *EdgePeer) handleDone(sess *peerSession, raw json.RawMessage) {
	var msg struct {
		TxID        string `json:"txId"`
		SHA256      string `json:"sha256"`
		TotalChunks uint32 `json:"totalChunks"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil || msg.TxID == "" {
		return
	}
	ep.mu.Lock()
	tx := ep.incoming[msg.TxID]
	ep.mu.Unlock()
	if tx == nil || tx.roomName != sess.roomName || tx.peerID != sess.peerID {
		return
	}
	tx.mu.Lock()
	tx.doneReceived = true
	tx.senderSHA256 = strings.ToLower(strings.TrimSpace(msg.SHA256))
	if msg.TotalChunks > 0 {
		tx.totalChunks = msg.TotalChunks
	}
	tx.mu.Unlock()
	ep.tryFinalizeIncoming(sess, tx)
}

func (ep *EdgePeer) tryFinalizeIncoming(sess *peerSession, tx *incomingTransfer) {
	tx.mu.Lock()
	if !tx.doneReceived || tx.finalized || tx.cancelled || tx.expectedIdx < tx.totalChunks {
		tx.mu.Unlock()
		return
	}
	tx.finalized = true
	localHash := hex.EncodeToString(tx.hasher.Sum(nil))
	verified := tx.senderSHA256 != "" && tx.senderSHA256 == localHash
	if tx.file != nil {
		_ = tx.file.Close()
		tx.file = nil
	}
	partPath := tx.partPath
	targetDir := tx.targetDir
	safeName := tx.name
	dw := tx.driveWrite
	recvBytes := tx.recvBytes
	tx.mu.Unlock()

	ep.mu.Lock()
	delete(ep.incoming, tx.txID)
	ep.mu.Unlock()

	ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-verified", map[string]any{
		"txId":   tx.txID,
		"ok":     verified,
		"sha256": localHash,
	})

	if !verified {
		_ = os.Remove(partPath)
		if dw != nil {
			ep.sendEncryptedSignal(sess, "ktp-drive-write-done", map[string]any{
				"token":  dw.token,
				"ok":     false,
				"reason": "sha256-mismatch",
			})
		}
		return
	}

	var destPath string
	if dw != nil {
		destPath = filepath.Join(targetDir, safeName)
	} else {
		destPath = uniqueDestPath(targetDir, safeName)
	}
	if err := os.Rename(partPath, destPath); err != nil {
		_ = os.Remove(partPath)
		if dw != nil {
			ep.sendEncryptedSignal(sess, "ktp-drive-write-done", map[string]any{
				"token":  dw.token,
				"ok":     false,
				"reason": err.Error(),
			})
		} else {
			ep.sendText(sess, fmt.Sprintf("Failed to finalize %s: %v", safeName, err))
		}
		return
	}

	if dw != nil {
		relPath := safeName
		if dw.dirPath != "" {
			relPath = dw.dirPath + "/" + safeName
		}
		ep.sendEncryptedSignal(sess, "ktp-drive-write-done", map[string]any{
			"token": dw.token,
			"ok":    true,
			"path":  relPath,
		})
		ep.reannounceAll()
	} else {
		ep.sendText(sess, fmt.Sprintf("Saved to Inbox: %s (%s)", filepath.Base(destPath), formatBytes(recvBytes)))
		if ep.inboxInsideDrive() {
			ep.reannounceAll()
		}
	}
}

func (ep *EdgePeer) abortIncoming(sess *peerSession, tx *incomingTransfer, reason string) {
	tx.mu.Lock()
	if tx.cancelled {
		tx.mu.Unlock()
		return
	}
	tx.cancelled = true
	if tx.file != nil {
		_ = tx.file.Close()
		tx.file = nil
	}
	partPath := tx.partPath
	dw := tx.driveWrite
	tx.mu.Unlock()

	ep.mu.Lock()
	delete(ep.incoming, tx.txID)
	ep.mu.Unlock()
	if partPath != "" {
		_ = os.Remove(partPath)
	}
	ep.hub.SendSignalFrom(sess.roomName, edgePeerID, sess.peerID, "ktp-verified", map[string]any{
		"txId":   tx.txID,
		"ok":     false,
		"sha256": "",
	})
	if dw != nil {
		ep.sendEncryptedSignal(sess, "ktp-drive-write-done", map[string]any{
			"token":  dw.token,
			"ok":     false,
			"reason": reason,
		})
	}
}

func (ep *EdgePeer) handleCancel(sess *peerSession, raw json.RawMessage) {
	var msg struct {
		TxID string `json:"txId"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil || msg.TxID == "" {
		return
	}
	ep.mu.Lock()
	if out := ep.outgoing[msg.TxID]; out != nil && out.roomName == sess.roomName && out.peerID == sess.peerID {
		out.mu.Lock()
		if !out.cancelled {
			out.cancelled = true
			close(out.cancelCh)
		}
		out.mu.Unlock()
		delete(ep.outgoing, msg.TxID)
	}
	if inc := ep.incoming[msg.TxID]; inc != nil && inc.roomName == sess.roomName && inc.peerID == sess.peerID {
		inc.mu.Lock()
		inc.cancelled = true
		if inc.file != nil {
			_ = inc.file.Close()
			inc.file = nil
		}
		if inc.partPath != "" {
			_ = os.Remove(inc.partPath)
		}
		inc.mu.Unlock()
		delete(ep.incoming, msg.TxID)
	}
	ep.mu.Unlock()
}

func sanitizeSegment(name string) (string, bool) {
	s := strings.TrimSpace(strings.ReplaceAll(name, "\\", "/"))
	if s == "" || s == "." || s == ".." {
		return "", false
	}
	if strings.ContainsAny(s, "/\x00") {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	if strings.HasPrefix(s, partFilePrefix) {
		return "", false
	}
	return s, true
}

func sanitizeRelPath(rel string) (string, error) {
	s := strings.TrimSpace(strings.ReplaceAll(rel, "\\", "/"))
	s = strings.Trim(s, "/")
	if s == "" {
		return "", nil
	}
	if strings.ContainsRune(s, '\x00') {
		return "", errors.New("null byte in path")
	}
	parts := strings.Split(s, "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", errors.New("path traversal rejected")
		}
		seg, ok := sanitizeSegment(p)
		if !ok {
			return "", errors.New("invalid path segment")
		}
		clean = append(clean, seg)
	}
	return strings.Join(clean, "/"), nil
}

// safeJoin joins a sanitized relative path onto root and guards against symlink escapes.
func safeJoin(root, rel string) (string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		rootReal = rootAbs
	}
	candidate := filepath.Clean(filepath.Join(rootReal, filepath.FromSlash(rel)))
	r, err := filepath.Rel(rootReal, candidate)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", errors.New("path escapes root")
	}

	// Verify deepest existing ancestor does not symlink outside rootReal
	probe := candidate
	for {
		resolved, err := filepath.EvalSymlinks(probe)
		if err == nil {
			rr, err := filepath.Rel(rootReal, resolved)
			if err != nil || rr == ".." || strings.HasPrefix(rr, ".."+string(filepath.Separator)) {
				return "", errors.New("symlink escapes root")
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	return candidate, nil
}

func uniqueDestPath(dir, name string) string {
	candidate := filepath.Join(dir, name)
	if _, err := os.Stat(candidate); errors.Is(err, os.ErrNotExist) {
		return candidate
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 1; i < 10000; i++ {
		alt := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", base, i, ext))
		if _, err := os.Stat(alt); errors.Is(err, os.ErrNotExist) {
			return alt
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, time.Now().UnixNano(), ext))
}

func detectMIME(name string) string {
	if ext := filepath.Ext(name); ext != "" {
		if m := mime.TypeByExtension(ext); m != "" {
			return m
		}
	}
	return "application/octet-stream"
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit && exp < 4; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGT"[exp])
}

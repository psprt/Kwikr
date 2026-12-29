package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	stalePeerTimeout = 120 * time.Second
	edgeHomeLANKey   = "edge-home-lan"
)

// PeerSink delivers signaling text or binary relay frames to a peer (WS or in-process EdgePeer).
type PeerSink interface {
	SendText(msg string)
	SendBinary(data []byte)
	Close(code uint16, reason string)
}

// PublicPeer matches the JSON shape expected by Kwikr clients.
type PublicPeer struct {
	ID       string         `json:"id"`
	DeviceID string         `json:"deviceId"`
	Name     string         `json:"name"`
	OS       string         `json:"os"`
	Browser  string         `json:"browser"`
	PubKey   map[string]any `json:"pubKey"`
}

// Peer tracks a connected signaling participant inside a room.
type Peer struct {
	ID       string
	DeviceID string
	Name     string
	OS       string
	Browser  string
	PubKey   map[string]any
	Ready    bool
	Virtual  bool
	LastSeen time.Time
	Sink     PeerSink
}

func (p *Peer) public() PublicPeer {
	return PublicPeer{
		ID:       p.ID,
		DeviceID: p.DeviceID,
		Name:     p.Name,
		OS:       p.OS,
		Browser:  p.Browser,
		PubKey:   p.PubKey,
	}
}

type wsPeerSink struct {
	ws *WSConn
}

func (s *wsPeerSink) SendText(msg string)           { _ = s.ws.SendText(msg) }
func (s *wsPeerSink) SendBinary(data []byte)        { _ = s.ws.SendBinary(data) }
func (s *wsPeerSink) Close(code uint16, rsn string) { _ = s.ws.Close(code, rsn) }

// EdgePeerListener receives room events when an in-process EdgePeer is attached.
type EdgePeerListener interface {
	PublicInfo() PublicPeer
	OnPeerJoin(roomName string, peer PublicPeer)
	OnPeerLeave(roomName string, peerID string)
	OnSignal(roomName string, fromID string, kind string, payload json.RawMessage)
	OnBinary(roomName string, fromID string, inner []byte)
}

// Hub manages KTP/1 rooms, presence, deduplication, and binary relay routing.
type Hub struct {
	cfg      *Config
	mu       sync.RWMutex
	rooms    map[string]map[string]*Peer
	edgePeer EdgePeerListener
}

// NewHub creates a new signaling and relay Hub.
func NewHub(cfg *Config) *Hub {
	return &Hub{
		cfg:   cfg,
		rooms: make(map[string]map[string]*Peer),
	}
}

// HomeLANRoomName returns the canonical unified LAN room name and hint.
func HomeLANRoomName() (roomName, hint string) {
	hash := sha256Hex("kwikr-lan-v1:" + edgeHomeLANKey)
	return "lan:" + hash, strings.ToUpper(hash[:6])
}

// AttachEdgePeer registers the virtual headless peer into the configured rooms.
func (h *Hub) AttachEdgePeer(ep EdgePeerListener) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.edgePeer = ep
	if ep == nil {
		return
	}
	info := ep.PublicInfo()
	vp := &Peer{
		ID:       info.ID,
		DeviceID: info.DeviceID,
		Name:     info.Name,
		OS:       info.OS,
		Browser:  info.Browser,
		PubKey:   info.PubKey,
		Ready:    true,
		Virtual:  true,
		LastSeen: time.Now(),
	}
	if h.cfg.EdgePeer.JoinLAN {
		rn, _ := HomeLANRoomName()
		h.ensureRoomLocked(rn)[vp.ID] = vp
	}
	for _, raw := range h.cfg.EdgePeer.Spaces {
		if sp := SanitizeSpace(raw); sp != "" {
			h.ensureRoomLocked("space:" + sp)[vp.ID] = vp
		}
	}
}

func (h *Hub) ensureRoomLocked(name string) map[string]*Peer {
	r, ok := h.rooms[name]
	if !ok {
		r = make(map[string]*Peer)
		h.rooms[name] = r
	}
	return r
}

// Stats returns the count of active rooms and non-virtual connected peers.
func (h *Hub) Stats() (roomCount, peerCount int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	roomCount = len(h.rooms)
	for _, r := range h.rooms {
		for _, p := range r {
			if p.Ready && !p.Virtual {
				peerCount++
			}
		}
	}
	return roomCount, peerCount
}

// SendSignalFrom delivers a signaling message from a virtual peer ID to targetID in roomName.
func (h *Hub) SendSignalFrom(roomName, fromID, targetID, kind string, payload any) bool {
	msgBytes, err := json.Marshal(map[string]any{
		"type":    "signal",
		"from":    fromID,
		"kind":    kind,
		"payload": payload,
	})
	if err != nil {
		return false
	}
	h.mu.RLock()
	r := h.rooms[roomName]
	var sink PeerSink
	if r != nil {
		if target := r[targetID]; target != nil && !target.Virtual {
			sink = target.Sink
		}
	}
	h.mu.RUnlock()
	if sink == nil {
		return false
	}
	sink.SendText(string(msgBytes))
	return true
}

// SendBinaryFrom wraps inner in a 0x12 relay envelope and sends it to targetID in roomName.
func (h *Hub) SendBinaryFrom(roomName, fromID, targetID string, inner []byte) bool {
	h.mu.RLock()
	r := h.rooms[roomName]
	var sink PeerSink
	if r != nil {
		if target := r[targetID]; target != nil && !target.Virtual {
			sink = target.Sink
		}
	}
	h.mu.RUnlock()
	if sink == nil {
		return false
	}
	env := WrapRelayEnvelope(targetID, fromID, inner)
	sink.SendBinary(env)
	return true
}

// ListPeers returns ready peers in roomName excluding excludeID.
func (h *Hub) ListPeers(roomName, excludeID string) []PublicPeer {
	h.mu.RLock()
	defer h.mu.RUnlock()
	r := h.rooms[roomName]
	if r == nil {
		return nil
	}
	out := make([]PublicPeer, 0, len(r))
	for _, p := range r {
		if p.ID == excludeID || !p.Ready {
			continue
		}
		out = append(out, p.public())
	}
	return out
}

// CloseAll closes every connected WebSocket client.
func (h *Hub) CloseAll() {
	h.mu.Lock()
	var sinks []PeerSink
	for _, r := range h.rooms {
		for id, p := range r {
			if !p.Virtual && p.Sink != nil {
				sinks = append(sinks, p.Sink)
				delete(r, id)
			}
		}
	}
	h.mu.Unlock()
	for _, s := range sinks {
		s.Close(1001, "server shutting down")
	}
}

// SanitizeSpace matches server/kwikr-server.mjs rules: uppercase alphanumeric, length 6..32.
func SanitizeSpace(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(raw) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) < 6 || len(s) > 32 {
		return ""
	}
	return s
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func normalizeLanIP(raw string) string {
	ip := strings.ToLower(strings.TrimSpace(raw))
	if ip == "" {
		return "local"
	}
	ip = strings.TrimPrefix(ip, "::ffff:")
	if addr, err := netip.ParseAddr(ip); err == nil {
		addr = addr.Unmap()
		if addr.Is6() {
			p, err := addr.Prefix(64)
			if err == nil {
				return p.Masked().String()
			}
		}
		return addr.String()
	}
	if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "::ffff:") {
		left := ip
		if idx := strings.Index(ip, "::"); idx >= 0 {
			left = ip[:idx]
		}
		parts := strings.Split(left, ":")
		filtered := make([]string, 0, 4)
		for _, pt := range parts {
			if pt != "" {
				filtered = append(filtered, pt)
			}
			if len(filtered) == 4 {
				break
			}
		}
		return strings.Join(filtered, ":") + "::/64"
	}
	return ip
}

func (h *Hub) resolveRoom(r *http.Request) (roomName, roomType, roomHint string) {
	q := r.URL.Query()
	if sp := SanitizeSpace(q.Get("space")); sp != "" {
		return "space:" + sp, "space", sp
	}
	if sim := strings.TrimSpace(q.Get("simIp")); sim != "" {
		ip := normalizeLanIP(sim)
		hash := sha256Hex("kwikr-lan-v1:" + ip)
		return "lan:" + hash, "lan", strings.ToUpper(hash[:6])
	}
	if sim := strings.TrimSpace(r.Header.Get("X-Simulated-IP")); sim != "" {
		ip := normalizeLanIP(sim)
		hash := sha256Hex("kwikr-lan-v1:" + ip)
		return "lan:" + hash, "lan", strings.ToUpper(hash[:6])
	}

	rawIP := ""
	if h.cfg.TrustProxyHeaders {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			rawIP = cf
		} else if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			rawIP = strings.TrimSpace(strings.Split(xff, ",")[0])
		}
	}
	if rawIP == "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil {
			rawIP = host
		} else {
			rawIP = r.RemoteAddr
		}
	}
	rawIP = strings.TrimPrefix(rawIP, "::ffff:")
	if addr, err := netip.ParseAddr(rawIP); err == nil && h.cfg.IsLANIP(addr) {
		rn, hint := HomeLANRoomName()
		return rn, "lan", hint
	}
	ip := normalizeLanIP(rawIP)
	hash := sha256Hex("kwikr-lan-v1:" + ip)
	return "lan:" + hash, "lan", strings.ToUpper(hash[:6])
}

func newPeerID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type wsClientMsg struct {
	Type     string          `json:"type"`
	T        any             `json:"t,omitempty"`
	DeviceID string          `json:"deviceId,omitempty"`
	Name     string          `json:"name,omitempty"`
	OS       string          `json:"os,omitempty"`
	Browser  string          `json:"browser,omitempty"`
	PubKey   map[string]any  `json:"pubKey,omitempty"`
	To       string          `json:"to,omitempty"`
	Kind     string          `json:"kind,omitempty"`
	Payload  json.RawMessage `json:"payload,omitempty"`
}

// HandleWS upgrades and services a KTP/1 signaling & E2EE relay WebSocket connection.
func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request) {
	ws, err := UpgradeWebSocket(w, r)
	if err != nil {
		http.Error(w, "Bad WebSocket upgrade", http.StatusBadRequest)
		return
	}

	roomName, roomType, roomHint := h.resolveRoom(r)
	peerID := newPeerID()
	peer := &Peer{
		ID:       peerID,
		Name:     "Device",
		OS:       "Web",
		Browser:  "Browser",
		LastSeen: time.Now(),
		Sink:     &wsPeerSink{ws: ws},
	}

	h.mu.Lock()
	h.ensureRoomLocked(roomName)[peerID] = peer
	h.mu.Unlock()

	defer func() {
		h.removePeer(roomName, peerID)
		_ = ws.Close(1000, "")
	}()

	for {
		isBin, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if isBin {
			h.handleBinary(roomName, peer, data)
			continue
		}
		var msg wsClientMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		switch msg.Type {
		case "ping":
			h.handlePing(roomName, peer, msg.T)
		case "hello":
			h.handleHello(roomName, roomType, roomHint, peer, msg)
		case "update-profile":
			h.handleUpdateProfile(roomName, peer, msg.Name)
		case "signal":
			h.handleSignal(roomName, peer, msg.To, msg.Kind, msg.Payload)
		}
	}
}

func (h *Hub) handleBinary(roomName string, sender *Peer, data []byte) {
	toID, _, inner, ok := UnwrapRelayEnvelope(data)
	if !ok {
		return
	}
	now := time.Now()
	h.mu.Lock()
	sender.LastSeen = now
	r := h.rooms[roomName]
	var target *Peer
	if r != nil {
		target = r[toID]
	}
	var ep EdgePeerListener
	var sink PeerSink
	if target != nil {
		if target.Virtual {
			ep = h.edgePeer
		} else {
			sink = target.Sink
		}
	}
	h.mu.Unlock()

	if ep != nil {
		// Copy inner slice so caller buffers are never aliased across goroutines
		cp := make([]byte, len(inner))
		copy(cp, inner)
		ep.OnBinary(roomName, sender.ID, cp)
		return
	}
	if sink != nil {
		// Server overwrites authenticated fromId
		out := WrapRelayEnvelope(toID, sender.ID, inner)
		sink.SendBinary(out)
	}
}

type staleEviction struct {
	id   string
	sink PeerSink
}

func (h *Hub) collectStaleLocked(roomName, exceptID string, now time.Time) ([]staleEviction, []PeerSink) {
	r := h.rooms[roomName]
	if r == nil {
		return nil, nil
	}
	var evicted []staleEviction
	for id, other := range r {
		if id == exceptID || !other.Ready || other.Virtual {
			continue
		}
		if now.Sub(other.LastSeen) > stalePeerTimeout {
			other.Ready = false
			delete(r, id)
			evicted = append(evicted, staleEviction{id: id, sink: other.Sink})
		}
	}
	if len(evicted) == 0 {
		return nil, nil
	}
	var recipients []PeerSink
	for _, p := range r {
		if p.Ready && !p.Virtual && p.Sink != nil {
			recipients = append(recipients, p.Sink)
		}
	}
	return evicted, recipients
}

func (h *Hub) handlePing(roomName string, peer *Peer, t any) {
	now := time.Now()
	h.mu.Lock()
	peer.LastSeen = now
	evicted, recipients := h.collectStaleLocked(roomName, peer.ID, now)
	ep := h.edgePeer
	selfSink := peer.Sink
	hasVirtual := h.hasVirtualLocked(roomName)
	h.mu.Unlock()

	for _, ev := range evicted {
		b, _ := json.Marshal(map[string]any{"type": "peer-leave", "id": ev.id})
		txt := string(b)
		for _, s := range recipients {
			s.SendText(txt)
		}
		if ep != nil && hasVirtual {
			ep.OnPeerLeave(roomName, ev.id)
		}
		if ev.sink != nil {
			ev.sink.Close(1000, "stale")
		}
	}

	pong, _ := json.Marshal(map[string]any{"type": "pong", "t": t})
	selfSink.SendText(string(pong))
}

func (h *Hub) hasVirtualLocked(roomName string) bool {
	r := h.rooms[roomName]
	if r == nil {
		return false
	}
	for _, p := range r {
		if p.Virtual {
			return true
		}
	}
	return false
}

func (h *Hub) handleHello(roomName, roomType, roomHint string, peer *Peer, msg wsClientMsg) {
	now := time.Now()
	deviceID := trimMax(msg.DeviceID, 32)
	name := trimMax(msg.Name, 48)
	if name == "" {
		name = "Device"
	}
	osName := trimMax(msg.OS, 24)
	if osName == "" {
		osName = "Web"
	}
	browser := trimMax(msg.Browser, 24)
	if browser == "" {
		browser = "Browser"
	}

	h.mu.Lock()
	peer.DeviceID = deviceID
	peer.Name = name
	peer.OS = osName
	peer.Browser = browser
	peer.PubKey = msg.PubKey
	peer.Ready = true
	peer.LastSeen = now

	r := h.ensureRoomLocked(roomName)
	peers := make([]PublicPeer, 0, len(r))
	var replacedID string
	var replacedSink PeerSink
	var evicted []staleEviction
	var others []PeerSink

	for id, other := range r {
		if id == peer.ID || !other.Ready {
			continue
		}
		sameInstance := !other.Virtual && deviceID != "" && other.DeviceID != "" && other.DeviceID == deviceID
		if sameInstance {
			replacedID = id
			other.Ready = false
			replacedSink = other.Sink
			delete(r, id)
			continue
		}
		if !other.Virtual && now.Sub(other.LastSeen) > stalePeerTimeout {
			other.Ready = false
			delete(r, id)
			evicted = append(evicted, staleEviction{id: id, sink: other.Sink})
			continue
		}
		peers = append(peers, other.public())
		if !other.Virtual && other.Sink != nil {
			others = append(others, other.Sink)
		}
	}
	pub := peer.public()
	selfSink := peer.Sink
	ep := h.edgePeer
	hasVirtual := h.hasVirtualLocked(roomName)
	h.mu.Unlock()

	if replacedSink != nil {
		replacedSink.Close(4009, "replaced")
	}
	for _, ev := range evicted {
		b, _ := json.Marshal(map[string]any{"type": "peer-leave", "id": ev.id})
		txt := string(b)
		for _, s := range others {
			s.SendText(txt)
		}
		if ep != nil && hasVirtual {
			ep.OnPeerLeave(roomName, ev.id)
		}
		if ev.sink != nil {
			ev.sink.Close(1000, "stale")
		}
	}

	welcome, _ := json.Marshal(map[string]any{
		"type":     "welcome",
		"selfId":   peer.ID,
		"roomType": roomType,
		"roomHint": roomHint,
		"peers":    peers,
	})
	selfSink.SendText(string(welcome))

	joinMap := map[string]any{
		"type": "peer-join",
		"peer": pub,
	}
	if replacedID != "" {
		joinMap["replacedId"] = replacedID
	}
	joinBytes, _ := json.Marshal(joinMap)
	joinTxt := string(joinBytes)
	for _, s := range others {
		s.SendText(joinTxt)
	}
	if ep != nil && hasVirtual {
		if replacedID != "" {
			ep.OnPeerLeave(roomName, replacedID)
		}
		ep.OnPeerJoin(roomName, pub)
	}
}

func (h *Hub) handleUpdateProfile(roomName string, peer *Peer, rawName string) {
	name := trimMax(strings.TrimSpace(rawName), 48)
	if name == "" {
		return
	}
	h.mu.Lock()
	peer.Name = name
	pub := peer.public()
	r := h.rooms[roomName]
	var others []PeerSink
	if r != nil {
		for id, other := range r {
			if id != peer.ID && other.Ready && !other.Virtual && other.Sink != nil {
				others = append(others, other.Sink)
			}
		}
	}
	h.mu.Unlock()

	b, _ := json.Marshal(map[string]any{"type": "peer-update", "peer": pub})
	txt := string(b)
	for _, s := range others {
		s.SendText(txt)
	}
}

func (h *Hub) handleSignal(roomName string, sender *Peer, targetID, kind string, payload json.RawMessage) {
	if targetID == "" {
		return
	}
	now := time.Now()
	h.mu.Lock()
	sender.LastSeen = now
	r := h.rooms[roomName]
	var target *Peer
	if r != nil {
		target = r[targetID]
	}
	var ep EdgePeerListener
	var sink PeerSink
	if target != nil {
		if target.Virtual {
			ep = h.edgePeer
		} else {
			sink = target.Sink
		}
	}
	h.mu.Unlock()

	if ep != nil {
		cp := make(json.RawMessage, len(payload))
		copy(cp, payload)
		ep.OnSignal(roomName, sender.ID, kind, cp)
		return
	}
	if sink != nil {
		b, err := json.Marshal(map[string]any{
			"type":    "signal",
			"from":    sender.ID,
			"kind":    kind,
			"payload": payload,
		})
		if err == nil {
			sink.SendText(string(b))
		}
	}
}

func (h *Hub) removePeer(roomName, peerID string) {
	h.mu.Lock()
	r := h.rooms[roomName]
	if r == nil {
		h.mu.Unlock()
		return
	}
	p, ok := r[peerID]
	if !ok {
		h.mu.Unlock()
		return
	}
	wasReady := p.Ready
	delete(r, peerID)
	var others []PeerSink
	hasVirtual := false
	for _, other := range r {
		if other.Virtual {
			hasVirtual = true
		} else if other.Ready && other.Sink != nil {
			others = append(others, other.Sink)
		}
	}
	if len(r) == 0 {
		delete(h.rooms, roomName)
	}
	ep := h.edgePeer
	h.mu.Unlock()

	if wasReady {
		b, _ := json.Marshal(map[string]any{"type": "peer-leave", "id": peerID})
		txt := string(b)
		for _, s := range others {
			s.SendText(txt)
		}
		if ep != nil && hasVirtual {
			ep.OnPeerLeave(roomName, peerID)
		}
	}
}

func trimMax(s string, maxLen int) string {
	r := []rune(s)
	if len(r) > maxLen {
		return string(r[:maxLen])
	}
	return s
}

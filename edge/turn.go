package main

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	stunMagicCookie     uint32 = 0x2112A442
	stunHeaderLen              = 20
	stunFingerprintXOR  uint32 = 0x5354554E
	turnTransportUDP    byte   = 17
	turnChannelMin      uint16 = 0x4000
	turnChannelMax      uint16 = 0x7FFF
	turnPermTTL                = 5 * time.Minute
	turnChannelTTL             = 10 * time.Minute
	turnNonceTTL               = time.Hour
	turnReaperInterval         = 15 * time.Second
	turnSoftwareLabel          = "kwikr-edge"
	turnMaxPacketSize          = 65535

	// STUN / TURN message types (RFC 5389 / RFC 5766)
	stunBindingReq      uint16 = 0x0001
	stunBindingResp     uint16 = 0x0101
	turnAllocateReq     uint16 = 0x0003
	turnAllocateResp    uint16 = 0x0103
	turnAllocateErr     uint16 = 0x0113
	turnRefreshReq      uint16 = 0x0004
	turnRefreshResp     uint16 = 0x0104
	turnRefreshErr      uint16 = 0x0114
	turnCreatePermReq   uint16 = 0x0008
	turnCreatePermResp  uint16 = 0x0108
	turnCreatePermErr   uint16 = 0x0118
	turnChannelBindReq  uint16 = 0x0009
	turnChannelBindResp uint16 = 0x0109
	turnChannelBindErr  uint16 = 0x0119
	turnSendInd         uint16 = 0x0016
	turnDataInd         uint16 = 0x0017

	// STUN / TURN attribute types
	attrUsername           uint16 = 0x0006
	attrMessageIntegrity   uint16 = 0x0008
	attrErrorCode          uint16 = 0x0009
	attrChannelNumber      uint16 = 0x000C
	attrLifetime           uint16 = 0x000D
	attrXorPeerAddr        uint16 = 0x0012
	attrData               uint16 = 0x0013
	attrRealm              uint16 = 0x0014
	attrNonce              uint16 = 0x0015
	attrXorRelayedAddr     uint16 = 0x0016
	attrRequestedTransport uint16 = 0x0019
	attrXorMappedAddr      uint16 = 0x0020
	attrSoftware           uint16 = 0x8022
	attrFingerprint        uint16 = 0x8028
)

type stunAttr struct {
	typ    uint16
	val    []byte
	offset int // byte offset of TLV header within raw packet
}

type stunMsg struct {
	typ   uint16
	txID  [12]byte
	attrs []stunAttr
	raw   []byte
}

func parseSTUNMsg(raw []byte) (*stunMsg, error) {
	if len(raw) < stunHeaderLen {
		return nil, errors.New("packet too short")
	}
	if (raw[0] & 0xC0) != 0 {
		return nil, errors.New("not a STUN message")
	}
	msgLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if (msgLen & 3) != 0 || stunHeaderLen+msgLen > len(raw) {
		return nil, errors.New("invalid STUN message length")
	}
	cookie := binary.BigEndian.Uint32(raw[4:8])
	if cookie != stunMagicCookie {
		return nil, errors.New("invalid STUN magic cookie")
	}
	m := &stunMsg{
		typ: binary.BigEndian.Uint16(raw[0:2]),
		raw: raw[:stunHeaderLen+msgLen],
	}
	copy(m.txID[:], raw[8:20])

	off := stunHeaderLen
	end := stunHeaderLen + msgLen
	for off < end {
		if off+4 > end {
			return nil, errors.New("truncated attribute header")
		}
		aTyp := binary.BigEndian.Uint16(raw[off : off+2])
		aLen := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		valStart := off + 4
		padded := (aLen + 3) &^ 3
		if valStart+padded > end {
			return nil, errors.New("truncated attribute value")
		}
		m.attrs = append(m.attrs, stunAttr{
			typ:    aTyp,
			val:    raw[valStart : valStart+aLen],
			offset: off,
		})
		off = valStart + padded
	}
	return m, nil
}

func (m *stunMsg) firstAttr(typ uint16) (stunAttr, bool) {
	for _, a := range m.attrs {
		if a.typ == typ {
			return a, true
		}
	}
	return stunAttr{}, false
}

func (m *stunMsg) allAttrs(typ uint16) []stunAttr {
	var out []stunAttr
	for _, a := range m.attrs {
		if a.typ == typ {
			out = append(out, a)
		}
	}
	return out
}

func decodeXorAddr(val []byte, txID [12]byte) (netip.AddrPort, error) {
	if len(val) < 8 || val[0] != 0 {
		return netip.AddrPort{}, errors.New("invalid xor address")
	}
	port := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16)
	var cookie [4]byte
	binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)

	switch val[1] {
	case 0x01: // IPv4
		if len(val) != 8 {
			return netip.AddrPort{}, errors.New("invalid xor IPv4 length")
		}
		var b [4]byte
		for i := 0; i < 4; i++ {
			b[i] = val[4+i] ^ cookie[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom4(b), port), nil
	case 0x02: // IPv6
		if len(val) != 20 {
			return netip.AddrPort{}, errors.New("invalid xor IPv6 length")
		}
		var mask [16]byte
		copy(mask[0:4], cookie[:])
		copy(mask[4:16], txID[:])
		var b [16]byte
		for i := 0; i < 16; i++ {
			b[i] = val[4+i] ^ mask[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(b), port), nil
	default:
		return netip.AddrPort{}, errors.New("unsupported address family")
	}
}

func encodeXorAddr(ap netip.AddrPort, txID [12]byte) []byte {
	addr := ap.Addr().Unmap()
	port := ap.Port() ^ uint16(stunMagicCookie>>16)
	var cookie [4]byte
	binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)

	if addr.Is4() {
		out := make([]byte, 8)
		out[1] = 0x01
		binary.BigEndian.PutUint16(out[2:4], port)
		ip4 := addr.As4()
		for i := 0; i < 4; i++ {
			out[4+i] = ip4[i] ^ cookie[i]
		}
		return out
	}
	out := make([]byte, 20)
	out[1] = 0x02
	binary.BigEndian.PutUint16(out[2:4], port)
	ip16 := addr.As16()
	var mask [16]byte
	copy(mask[0:4], cookie[:])
	copy(mask[4:16], txID[:])
	for i := 0; i < 16; i++ {
		out[4+i] = ip16[i] ^ mask[i]
	}
	return out
}

func encodeErrorCode(code int, reason string) []byte {
	out := make([]byte, 4+len(reason))
	out[2] = byte(code / 100)
	out[3] = byte(code % 100)
	copy(out[4:], reason)
	return out
}

type stunBuilder struct {
	buf []byte
}

func newSTUNBuilder(msgType uint16, txID [12]byte) *stunBuilder {
	b := make([]byte, stunHeaderLen, 256)
	binary.BigEndian.PutUint16(b[0:2], msgType)
	binary.BigEndian.PutUint32(b[4:8], stunMagicCookie)
	copy(b[8:20], txID[:])
	return &stunBuilder{buf: b}
}

func (sb *stunBuilder) addAttr(typ uint16, val []byte) {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], typ)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
	sb.buf = append(sb.buf, hdr[:]...)
	sb.buf = append(sb.buf, val...)
	if pad := (4 - (len(val) & 3)) & 3; pad > 0 {
		sb.buf = append(sb.buf, make([]byte, pad)...)
	}
}

func (sb *stunBuilder) addUint32(typ uint16, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	sb.addAttr(typ, b[:])
}

func (sb *stunBuilder) addIntegrity(key []byte) {
	// Patch header length to include MESSAGE-INTEGRITY (4B header + 20B HMAC = 24B)
	msgLen := len(sb.buf) - stunHeaderLen + 24
	binary.BigEndian.PutUint16(sb.buf[2:4], uint16(msgLen))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(sb.buf)
	sum := mac.Sum(nil)
	sb.addAttr(attrMessageIntegrity, sum)
}

func (sb *stunBuilder) addFingerprint() {
	// Patch header length to include FINGERPRINT (4B header + 4B CRC = 8B)
	msgLen := len(sb.buf) - stunHeaderLen + 8
	binary.BigEndian.PutUint16(sb.buf[2:4], uint16(msgLen))
	crc := crc32.ChecksumIEEE(sb.buf) ^ stunFingerprintXOR
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], crc)
	sb.addAttr(attrFingerprint, b[:])
}

func (sb *stunBuilder) bytes() []byte {
	binary.BigEndian.PutUint16(sb.buf[2:4], uint16(len(sb.buf)-stunHeaderLen))
	return sb.buf
}

func longTermKey(username, realm, password string) []byte {
	sum := md5.Sum([]byte(username + ":" + realm + ":" + password))
	return sum[:]
}

func verifyMessageIntegrity(msg *stunMsg, key []byte) bool {
	mi, ok := msg.firstAttr(attrMessageIntegrity)
	if !ok || len(mi.val) != 20 {
		return false
	}
	// Copy prefix up to MI attribute and patch length field per RFC 5389 §15.4
	prefix := make([]byte, mi.offset)
	copy(prefix, msg.raw[:mi.offset])
	binary.BigEndian.PutUint16(prefix[2:4], uint16(mi.offset-stunHeaderLen+24))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(prefix)
	expected := mac.Sum(nil)
	return hmac.Equal(expected, mi.val)
}

type channelBind struct {
	peer      netip.AddrPort
	expiresAt time.Time
}

type turnAllocation struct {
	key        string
	clientAddr *net.UDPAddr
	username   string
	ltKey      []byte
	txID       [12]byte
	relayConn  *net.UDPConn
	relayPort  int
	relayIP    netip.Addr
	expiresAt  time.Time
	closed     atomic.Bool

	mu             sync.RWMutex
	permissions    map[netip.Addr]time.Time
	channelsByNum  map[uint16]channelBind
	channelsByPeer map[netip.AddrPort]uint16
}

func (a *turnAllocation) hasPermission(ip netip.Addr, now time.Time) bool {
	ip = ip.Unmap()
	a.mu.RLock()
	exp, ok := a.permissions[ip]
	a.mu.RUnlock()
	return ok && now.Before(exp)
}

func (a *turnAllocation) channelForPeer(ap netip.AddrPort, now time.Time) (uint16, bool) {
	norm := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	a.mu.RLock()
	num, ok := a.channelsByPeer[norm]
	if ok {
		cb, ok2 := a.channelsByNum[num]
		if ok2 && now.Before(cb.expiresAt) {
			a.mu.RUnlock()
			return num, true
		}
	}
	a.mu.RUnlock()
	return 0, false
}

func (a *turnAllocation) peerForChannel(num uint16, now time.Time) (netip.AddrPort, bool) {
	a.mu.RLock()
	cb, ok := a.channelsByNum[num]
	a.mu.RUnlock()
	if !ok || !now.Before(cb.expiresAt) {
		return netip.AddrPort{}, false
	}
	return cb.peer, true
}

func (a *turnAllocation) close() {
	if a.closed.CompareAndSwap(false, true) {
		_ = a.relayConn.Close()
	}
}

// TURNServer is a zero-dependency pure-Go STUN/TURN UDP server (RFC 5389 + RFC 5766).
type TURNServer struct {
	cfg         *TURNConfig
	conn        *net.UDPConn
	nonceSecret [32]byte
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup

	mu          sync.Mutex
	allocs      map[string]*turnAllocation
	portCursor  int
	cachedHost4 netip.Addr
	cachedHost6 netip.Addr
	hostCacheAt time.Time
}

// NewTURNServer binds the configured UDP listener and starts serving STUN/TURN traffic.
func NewTURNServer(cfg *TURNConfig) (*TURNServer, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("resolve turn listen %q: %w", cfg.Listen, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen turn udp %q: %w", cfg.Listen, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ts := &TURNServer{
		cfg:    cfg,
		conn:   conn,
		ctx:    ctx,
		cancel: cancel,
		allocs: make(map[string]*turnAllocation),
	}
	_, _ = rand.Read(ts.nonceSecret[:])
	ts.wg.Add(2)
	go ts.serveLoop()
	go ts.reaperLoop()
	return ts, nil
}

// Addr returns the local bound UDP address (useful when listening on :0 in tests).
func (ts *TURNServer) Addr() net.Addr {
	return ts.conn.LocalAddr()
}

// Close stops accepting requests, closes all active relay allocations, and waits for goroutines.
func (ts *TURNServer) Close() error {
	ts.cancel()
	err := ts.conn.Close()

	ts.mu.Lock()
	toClose := make([]*turnAllocation, 0, len(ts.allocs))
	for k, a := range ts.allocs {
		toClose = append(toClose, a)
		delete(ts.allocs, k)
	}
	ts.mu.Unlock()
	for _, a := range toClose {
		a.close()
	}
	ts.wg.Wait()
	return err
}

func (ts *TURNServer) serveLoop() {
	defer ts.wg.Done()
	buf := make([]byte, turnMaxPacketSize)
	for {
		n, clientAddr, err := ts.conn.ReadFromUDP(buf)
		if err != nil {
			if ts.ctx.Err() != nil {
				return
			}
			continue
		}
		if n < 4 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if (pkt[0] & 0xC0) == 0x40 {
			ts.handleChannelData(pkt, clientAddr)
			continue
		}
		msg, err := parseSTUNMsg(pkt)
		if err != nil {
			continue
		}
		switch msg.typ {
		case stunBindingReq:
			ts.handleBinding(msg, clientAddr)
		case turnAllocateReq:
			ts.handleAllocate(msg, clientAddr)
		case turnRefreshReq:
			ts.handleRefresh(msg, clientAddr)
		case turnCreatePermReq:
			ts.handleCreatePermission(msg, clientAddr)
		case turnChannelBindReq:
			ts.handleChannelBind(msg, clientAddr)
		case turnSendInd:
			ts.handleSendIndication(msg, clientAddr)
		}
	}
}

func (ts *TURNServer) reaperLoop() {
	defer ts.wg.Done()
	t := time.NewTicker(turnReaperInterval)
	defer t.Stop()
	for {
		select {
		case <-ts.ctx.Done():
			return
		case now := <-t.C:
			var expired []*turnAllocation
			ts.mu.Lock()
			for k, a := range ts.allocs {
				if now.After(a.expiresAt) {
					expired = append(expired, a)
					delete(ts.allocs, k)
				}
			}
			ts.mu.Unlock()
			for _, a := range expired {
				a.close()
			}
		}
	}
}

func (ts *TURNServer) makeNonce(now time.Time) string {
	tsHex := strconv.FormatInt(now.Unix(), 16)
	mac := hmac.New(sha1.New, ts.nonceSecret[:])
	_, _ = mac.Write([]byte(tsHex))
	sig := hex.EncodeToString(mac.Sum(nil)[:8])
	return tsHex + ":" + sig
}

func (ts *TURNServer) verifyNonce(nonce string, now time.Time) (ok bool, stale bool) {
	parts := strings.SplitN(nonce, ":", 2)
	if len(parts) != 2 {
		return false, false
	}
	tsVal, err := strconv.ParseInt(parts[0], 16, 64)
	if err != nil {
		return false, false
	}
	mac := hmac.New(sha1.New, ts.nonceSecret[:])
	_, _ = mac.Write([]byte(parts[0]))
	want := hex.EncodeToString(mac.Sum(nil)[:8])
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(want)) != 1 {
		return false, false
	}
	age := now.Sub(time.Unix(tsVal, 0))
	if age > turnNonceTTL || age < -5*time.Minute {
		return false, true
	}
	return true, false
}

func (ts *TURNServer) lookupPassword(username string, now time.Time) (string, bool) {
	if ts.cfg.Username != "" && ts.cfg.Password != "" {
		if subtle.ConstantTimeCompare([]byte(username), []byte(ts.cfg.Username)) == 1 {
			return ts.cfg.Password, true
		}
	}
	if ts.cfg.SharedSecret != "" {
		parts := strings.SplitN(username, ":", 2)
		if len(parts) == 2 {
			if exp, err := strconv.ParseInt(parts[0], 10, 64); err == nil && exp >= now.Unix() {
				mac := hmac.New(sha1.New, []byte(ts.cfg.SharedSecret))
				_, _ = mac.Write([]byte(username))
				return base64.StdEncoding.EncodeToString(mac.Sum(nil)), true
			}
		}
	}
	return "", false
}

func (ts *TURNServer) authenticate(msg *stunMsg, errType uint16, clientAddr *net.UDPAddr) (username string, ltKey []byte, ok bool) {
	now := time.Now()
	uAttr, hasU := msg.firstAttr(attrUsername)
	rAttr, hasR := msg.firstAttr(attrRealm)
	nAttr, hasN := msg.firstAttr(attrNonce)
	_, hasMI := msg.firstAttr(attrMessageIntegrity)
	if !hasU || !hasR || !hasN || !hasMI {
		ts.sendAuthError(errType, msg.txID, 401, "Unauthorized", clientAddr, now)
		return "", nil, false
	}
	realm := string(rAttr.val)
	if realm != ts.cfg.Realm {
		ts.sendAuthError(errType, msg.txID, 401, "Unauthorized", clientAddr, now)
		return "", nil, false
	}
	nonceOK, stale := ts.verifyNonce(string(nAttr.val), now)
	if stale {
		ts.sendAuthError(errType, msg.txID, 438, "Stale Nonce", clientAddr, now)
		return "", nil, false
	}
	if !nonceOK {
		ts.sendAuthError(errType, msg.txID, 401, "Unauthorized", clientAddr, now)
		return "", nil, false
	}
	username = string(uAttr.val)
	pass, found := ts.lookupPassword(username, now)
	if !found {
		ts.sendAuthError(errType, msg.txID, 401, "Unauthorized", clientAddr, now)
		return "", nil, false
	}
	ltKey = longTermKey(username, realm, pass)
	if !verifyMessageIntegrity(msg, ltKey) {
		ts.sendAuthError(errType, msg.txID, 401, "Unauthorized", clientAddr, now)
		return "", nil, false
	}
	return username, ltKey, true
}

func (ts *TURNServer) sendAuthError(errType uint16, txID [12]byte, code int, reason string, to *net.UDPAddr, now time.Time) {
	sb := newSTUNBuilder(errType, txID)
	sb.addAttr(attrErrorCode, encodeErrorCode(code, reason))
	sb.addAttr(attrRealm, []byte(ts.cfg.Realm))
	sb.addAttr(attrNonce, []byte(ts.makeNonce(now)))
	sb.addAttr(attrSoftware, []byte(turnSoftwareLabel))
	sb.addFingerprint()
	_, _ = ts.conn.WriteToUDP(sb.bytes(), to)
}

func (ts *TURNServer) sendSignedError(errType uint16, txID [12]byte, code int, reason string, ltKey []byte, to *net.UDPAddr) {
	sb := newSTUNBuilder(errType, txID)
	sb.addAttr(attrErrorCode, encodeErrorCode(code, reason))
	sb.addAttr(attrSoftware, []byte(turnSoftwareLabel))
	if len(ltKey) > 0 {
		sb.addIntegrity(ltKey)
	}
	sb.addFingerprint()
	_, _ = ts.conn.WriteToUDP(sb.bytes(), to)
}

func udpAddrToAddrPort(u *net.UDPAddr) netip.AddrPort {
	if u == nil {
		return netip.AddrPort{}
	}
	if addr, ok := netip.AddrFromSlice(u.IP); ok {
		return netip.AddrPortFrom(addr.Unmap(), uint16(u.Port))
	}
	return netip.AddrPort{}
}

func (ts *TURNServer) isAllowedPeerAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if ip == netip.MustParseAddr("100.100.100.200") {
		return false
	}
	if ip.IsLoopback() {
		return ts.cfg.AllowLoopbackPeers
	}
	if ip.IsPrivate() || isCGNAT(ip) {
		return ts.cfg.AllowPrivatePeers
	}
	return true
}

func (ts *TURNServer) resolvePublicRelayIP(preferV6 bool) netip.Addr {
	if ts.cfg.PublicIP != "" {
		if addr, err := netip.ParseAddr(strings.TrimSpace(ts.cfg.PublicIP)); err == nil {
			return addr.Unmap()
		}
	}
	if ts.cfg.PublicHost != "" {
		ts.mu.Lock()
		fresh := time.Since(ts.hostCacheAt) < time.Minute
		v4, v6 := ts.cachedHost4, ts.cachedHost6
		ts.mu.Unlock()
		if !fresh {
			ctx, cancel := context.WithTimeout(ts.ctx, 3*time.Second)
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", ts.cfg.PublicHost)
			cancel()
			if err == nil {
				v4, v6 = netip.Addr{}, netip.Addr{}
				for _, ip := range ips {
					ip = ip.Unmap()
					if ip.Is4() && !v4.IsValid() {
						v4 = ip
					} else if ip.Is6() && !v6.IsValid() {
						v6 = ip
					}
				}
				ts.mu.Lock()
				ts.cachedHost4 = v4
				ts.cachedHost6 = v6
				ts.hostCacheAt = time.Now()
				ts.mu.Unlock()
			}
		}
		if preferV6 && v6.IsValid() {
			return v6
		}
		if v4.IsValid() {
			return v4
		}
		if v6.IsValid() {
			return v6
		}
	}
	if la, ok := ts.conn.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && !la.IP.IsUnspecified() {
		if addr, ok := netip.AddrFromSlice(la.IP); ok {
			return addr.Unmap()
		}
	}
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, ia := range ifaces {
			if ipnet, ok := ia.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if addr, ok := netip.AddrFromSlice(ipnet.IP); ok {
					addr = addr.Unmap()
					if (!preferV6 && addr.Is4()) || (preferV6 && addr.Is6() && !addr.IsLinkLocalUnicast()) {
						return addr
					}
				}
			}
		}
	}
	return netip.MustParseAddr("127.0.0.1")
}

func (ts *TURNServer) bindRelaySocket() (*net.UDPConn, int, error) {
	minP := ts.cfg.RelayMinPort
	maxP := ts.cfg.RelayMaxPort
	span := maxP - minP + 1
	ts.mu.Lock()
	start := ts.portCursor % span
	ts.portCursor = (ts.portCursor + 1) % span
	ts.mu.Unlock()

	for i := 0; i < span; i++ {
		port := minP + ((start + i) % span)
		c, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
		if err == nil {
			return c, port, nil
		}
	}
	return nil, 0, errors.New("no free relay ports")
}

func (ts *TURNServer) clampLifetime(msg *stunMsg) uint32 {
	maxTTL := uint32(ts.cfg.AllocationTTLSec)
	if a, ok := msg.firstAttr(attrLifetime); ok && len(a.val) == 4 {
		v := binary.BigEndian.Uint32(a.val)
		if v == 0 {
			return 0
		}
		if v > maxTTL {
			return maxTTL
		}
		return v
	}
	return maxTTL
}

func (ts *TURNServer) handleBinding(msg *stunMsg, clientAddr *net.UDPAddr) {
	sb := newSTUNBuilder(stunBindingResp, msg.txID)
	sb.addAttr(attrXorMappedAddr, encodeXorAddr(udpAddrToAddrPort(clientAddr), msg.txID))
	sb.addAttr(attrSoftware, []byte(turnSoftwareLabel))
	sb.addFingerprint()
	_, _ = ts.conn.WriteToUDP(sb.bytes(), clientAddr)
}

func (ts *TURNServer) handleAllocate(msg *stunMsg, clientAddr *net.UDPAddr) {
	username, ltKey, ok := ts.authenticate(msg, turnAllocateErr, clientAddr)
	if !ok {
		return
	}
	rt, hasRT := msg.firstAttr(attrRequestedTransport)
	if !hasRT || len(rt.val) != 4 {
		ts.sendSignedError(turnAllocateErr, msg.txID, 400, "Bad Request", ltKey, clientAddr)
		return
	}
	if rt.val[0] != turnTransportUDP {
		ts.sendSignedError(turnAllocateErr, msg.txID, 442, "Unsupported Transport Protocol", ltKey, clientAddr)
		return
	}

	key := clientAddr.String()
	now := time.Now()
	ttl := ts.clampLifetime(msg)
	if ttl == 0 {
		ttl = uint32(ts.cfg.AllocationTTLSec)
	}

	ts.mu.Lock()
	if existing, exists := ts.allocs[key]; exists && now.Before(existing.expiresAt) {
		sameTx := existing.txID == msg.txID
		relayAP := netip.AddrPortFrom(existing.relayIP, uint16(existing.relayPort))
		remTTL := uint32(time.Until(existing.expiresAt).Seconds())
		ts.mu.Unlock()
		if sameTx {
			sb := newSTUNBuilder(turnAllocateResp, msg.txID)
			sb.addAttr(attrXorRelayedAddr, encodeXorAddr(relayAP, msg.txID))
			sb.addUint32(attrLifetime, remTTL)
			sb.addAttr(attrXorMappedAddr, encodeXorAddr(udpAddrToAddrPort(clientAddr), msg.txID))
			sb.addAttr(attrSoftware, []byte(turnSoftwareLabel))
			sb.addIntegrity(ltKey)
			sb.addFingerprint()
			_, _ = ts.conn.WriteToUDP(sb.bytes(), clientAddr)
			return
		}
		ts.sendSignedError(turnAllocateErr, msg.txID, 437, "Allocation Mismatch", ltKey, clientAddr)
		return
	}
	if len(ts.allocs) >= ts.cfg.MaxAllocations {
		ts.mu.Unlock()
		ts.sendSignedError(turnAllocateErr, msg.txID, 508, "Insufficient Capacity", ltKey, clientAddr)
		return
	}
	ts.mu.Unlock()

	relayConn, relayPort, err := ts.bindRelaySocket()
	if err != nil {
		ts.sendSignedError(turnAllocateErr, msg.txID, 508, "Insufficient Capacity", ltKey, clientAddr)
		return
	}
	clientAP := udpAddrToAddrPort(clientAddr)
	relayIP := ts.resolvePublicRelayIP(clientAP.Addr().Is6())
	alloc := &turnAllocation{
		key:            key,
		clientAddr:     clientAddr,
		username:       username,
		ltKey:          ltKey,
		txID:           msg.txID,
		relayConn:      relayConn,
		relayPort:      relayPort,
		relayIP:        relayIP,
		expiresAt:      now.Add(time.Duration(ttl) * time.Second),
		permissions:    make(map[netip.Addr]time.Time),
		channelsByNum:  make(map[uint16]channelBind),
		channelsByPeer: make(map[netip.AddrPort]uint16),
	}

	ts.mu.Lock()
	if _, race := ts.allocs[key]; race {
		ts.mu.Unlock()
		alloc.close()
		ts.sendSignedError(turnAllocateErr, msg.txID, 437, "Allocation Mismatch", ltKey, clientAddr)
		return
	}
	ts.allocs[key] = alloc
	ts.mu.Unlock()

	ts.wg.Add(1)
	go ts.relayReadLoop(alloc)

	log.Printf("turn: allocated %s:%d for %s (user=%s ttl=%ds)", relayIP, relayPort, clientAddr, username, ttl)

	sb := newSTUNBuilder(turnAllocateResp, msg.txID)
	sb.addAttr(attrXorRelayedAddr, encodeXorAddr(netip.AddrPortFrom(relayIP, uint16(relayPort)), msg.txID))
	sb.addUint32(attrLifetime, ttl)
	sb.addAttr(attrXorMappedAddr, encodeXorAddr(clientAP, msg.txID))
	sb.addAttr(attrSoftware, []byte(turnSoftwareLabel))
	sb.addIntegrity(ltKey)
	sb.addFingerprint()
	_, _ = ts.conn.WriteToUDP(sb.bytes(), clientAddr)
}

func (ts *TURNServer) relayReadLoop(alloc *turnAllocation) {
	defer ts.wg.Done()
	buf := make([]byte, turnMaxPacketSize)
	for {
		n, peerAddr, err := alloc.relayConn.ReadFromUDP(buf)
		if err != nil {
			if alloc.closed.Load() || ts.ctx.Err() != nil {
				return
			}
			continue
		}
		now := time.Now()
		peerAP := udpAddrToAddrPort(peerAddr)
		if !peerAP.IsValid() || !alloc.hasPermission(peerAP.Addr(), now) {
			continue
		}
		if chanNum, ok := alloc.channelForPeer(peerAP, now); ok {
			pkt := make([]byte, 4+n)
			binary.BigEndian.PutUint16(pkt[0:2], chanNum)
			binary.BigEndian.PutUint16(pkt[2:4], uint16(n))
			copy(pkt[4:], buf[:n])
			_, _ = ts.conn.WriteToUDP(pkt, alloc.clientAddr)
			continue
		}
		var txID [12]byte
		_, _ = rand.Read(txID[:])
		sb := newSTUNBuilder(turnDataInd, txID)
		sb.addAttr(attrXorPeerAddr, encodeXorAddr(peerAP, txID))
		sb.addAttr(attrData, buf[:n])
		_, _ = ts.conn.WriteToUDP(sb.bytes(), alloc.clientAddr)
	}
}

func (ts *TURNServer) handleRefresh(msg *stunMsg, clientAddr *net.UDPAddr) {
	_, ltKey, ok := ts.authenticate(msg, turnRefreshErr, clientAddr)
	if !ok {
		return
	}
	key := clientAddr.String()
	ttl := ts.clampLifetime(msg)

	ts.mu.Lock()
	alloc, exists := ts.allocs[key]
	if !exists {
		ts.mu.Unlock()
		ts.sendSignedError(turnRefreshErr, msg.txID, 437, "Allocation Mismatch", ltKey, clientAddr)
		return
	}
	if ttl == 0 {
		delete(ts.allocs, key)
		ts.mu.Unlock()
		alloc.close()
	} else {
		alloc.expiresAt = time.Now().Add(time.Duration(ttl) * time.Second)
		ts.mu.Unlock()
	}

	sb := newSTUNBuilder(turnRefreshResp, msg.txID)
	sb.addUint32(attrLifetime, ttl)
	sb.addAttr(attrSoftware, []byte(turnSoftwareLabel))
	sb.addIntegrity(ltKey)
	sb.addFingerprint()
	_, _ = ts.conn.WriteToUDP(sb.bytes(), clientAddr)
}

func (ts *TURNServer) handleCreatePermission(msg *stunMsg, clientAddr *net.UDPAddr) {
	_, ltKey, ok := ts.authenticate(msg, turnCreatePermErr, clientAddr)
	if !ok {
		return
	}
	ts.mu.Lock()
	alloc := ts.allocs[clientAddr.String()]
	ts.mu.Unlock()
	if alloc == nil {
		ts.sendSignedError(turnCreatePermErr, msg.txID, 437, "Allocation Mismatch", ltKey, clientAddr)
		return
	}
	peerAttrs := msg.allAttrs(attrXorPeerAddr)
	if len(peerAttrs) == 0 {
		ts.sendSignedError(turnCreatePermErr, msg.txID, 400, "Bad Request", ltKey, clientAddr)
		return
	}
	ips := make([]netip.Addr, 0, len(peerAttrs))
	for _, a := range peerAttrs {
		ap, err := decodeXorAddr(a.val, msg.txID)
		if err != nil {
			ts.sendSignedError(turnCreatePermErr, msg.txID, 400, "Bad Request", ltKey, clientAddr)
			return
		}
		if !ts.isAllowedPeerAddr(ap.Addr()) {
			ts.sendSignedError(turnCreatePermErr, msg.txID, 403, "Forbidden", ltKey, clientAddr)
			return
		}
		ips = append(ips, ap.Addr().Unmap())
	}

	exp := time.Now().Add(turnPermTTL)
	alloc.mu.Lock()
	for _, ip := range ips {
		alloc.permissions[ip] = exp
	}
	alloc.mu.Unlock()

	sb := newSTUNBuilder(turnCreatePermResp, msg.txID)
	sb.addAttr(attrSoftware, []byte(turnSoftwareLabel))
	sb.addIntegrity(ltKey)
	sb.addFingerprint()
	_, _ = ts.conn.WriteToUDP(sb.bytes(), clientAddr)
}

func (ts *TURNServer) handleChannelBind(msg *stunMsg, clientAddr *net.UDPAddr) {
	_, ltKey, ok := ts.authenticate(msg, turnChannelBindErr, clientAddr)
	if !ok {
		return
	}
	ts.mu.Lock()
	alloc := ts.allocs[clientAddr.String()]
	ts.mu.Unlock()
	if alloc == nil {
		ts.sendSignedError(turnChannelBindErr, msg.txID, 437, "Allocation Mismatch", ltKey, clientAddr)
		return
	}
	cnAttr, hasCN := msg.firstAttr(attrChannelNumber)
	paAttr, hasPA := msg.firstAttr(attrXorPeerAddr)
	if !hasCN || len(cnAttr.val) != 4 || !hasPA {
		ts.sendSignedError(turnChannelBindErr, msg.txID, 400, "Bad Request", ltKey, clientAddr)
		return
	}
	chanNum := binary.BigEndian.Uint16(cnAttr.val[0:2])
	if chanNum < turnChannelMin || chanNum > turnChannelMax {
		ts.sendSignedError(turnChannelBindErr, msg.txID, 400, "Bad Request", ltKey, clientAddr)
		return
	}
	peerAP, err := decodeXorAddr(paAttr.val, msg.txID)
	if err != nil {
		ts.sendSignedError(turnChannelBindErr, msg.txID, 400, "Bad Request", ltKey, clientAddr)
		return
	}
	peerAP = netip.AddrPortFrom(peerAP.Addr().Unmap(), peerAP.Port())
	if !ts.isAllowedPeerAddr(peerAP.Addr()) {
		ts.sendSignedError(turnChannelBindErr, msg.txID, 403, "Forbidden", ltKey, clientAddr)
		return
	}

	now := time.Now()
	alloc.mu.Lock()
	if existing, exists := alloc.channelsByNum[chanNum]; exists && now.Before(existing.expiresAt) && existing.peer != peerAP {
		alloc.mu.Unlock()
		ts.sendSignedError(turnChannelBindErr, msg.txID, 400, "Bad Request", ltKey, clientAddr)
		return
	}
	if existingNum, exists := alloc.channelsByPeer[peerAP]; exists && existingNum != chanNum {
		if cb, ok2 := alloc.channelsByNum[existingNum]; ok2 && now.Before(cb.expiresAt) {
			alloc.mu.Unlock()
			ts.sendSignedError(turnChannelBindErr, msg.txID, 400, "Bad Request", ltKey, clientAddr)
			return
		}
	}
	alloc.channelsByNum[chanNum] = channelBind{peer: peerAP, expiresAt: now.Add(turnChannelTTL)}
	alloc.channelsByPeer[peerAP] = chanNum
	alloc.permissions[peerAP.Addr()] = now.Add(turnPermTTL)
	alloc.mu.Unlock()

	sb := newSTUNBuilder(turnChannelBindResp, msg.txID)
	sb.addAttr(attrSoftware, []byte(turnSoftwareLabel))
	sb.addIntegrity(ltKey)
	sb.addFingerprint()
	_, _ = ts.conn.WriteToUDP(sb.bytes(), clientAddr)
}

func (ts *TURNServer) handleSendIndication(msg *stunMsg, clientAddr *net.UDPAddr) {
	ts.mu.Lock()
	alloc := ts.allocs[clientAddr.String()]
	ts.mu.Unlock()
	if alloc == nil {
		return
	}
	paAttr, hasPA := msg.firstAttr(attrXorPeerAddr)
	dataAttr, hasData := msg.firstAttr(attrData)
	if !hasPA || !hasData {
		return
	}
	peerAP, err := decodeXorAddr(paAttr.val, msg.txID)
	if err != nil {
		return
	}
	peerAP = netip.AddrPortFrom(peerAP.Addr().Unmap(), peerAP.Port())
	if !ts.isAllowedPeerAddr(peerAP.Addr()) || !alloc.hasPermission(peerAP.Addr(), time.Now()) {
		return
	}
	_, _ = alloc.relayConn.WriteToUDP(dataAttr.val, net.UDPAddrFromAddrPort(peerAP))
}

func (ts *TURNServer) handleChannelData(pkt []byte, clientAddr *net.UDPAddr) {
	ts.mu.Lock()
	alloc := ts.allocs[clientAddr.String()]
	ts.mu.Unlock()
	if alloc == nil {
		return
	}
	chanNum := binary.BigEndian.Uint16(pkt[0:2])
	dataLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if chanNum < turnChannelMin || chanNum > turnChannelMax || 4+dataLen > len(pkt) {
		return
	}
	peerAP, ok := alloc.peerForChannel(chanNum, time.Now())
	if !ok || !ts.isAllowedPeerAddr(peerAP.Addr()) {
		return
	}
	_, _ = alloc.relayConn.WriteToUDP(pkt[4:4+dataLen], net.UDPAddrFromAddrPort(peerAP))
}

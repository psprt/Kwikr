package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func randTxID() [12]byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return id
}

func sendAndReadSTUN(t *testing.T, conn *net.UDPConn, pkt []byte) *stunMsg {
	t.Helper()
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	msg, err := parseSTUNMsg(buf[:n])
	if err != nil {
		t.Fatalf("parseSTUNMsg: %v", err)
	}
	return msg
}

func stunErrCode(msg *stunMsg) int {
	a, ok := msg.firstAttr(attrErrorCode)
	if !ok || len(a.val) < 4 {
		return 0
	}
	return int(a.val[2])*100 + int(a.val[3])
}

func startUDPEchoPeer(t *testing.T) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := ln.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = ln.WriteToUDP(buf[:n], from)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	ap := udpAddrToAddrPort(ln.LocalAddr().(*net.UDPAddr))
	return ln, ap
}

func TestTURNServerSTUNRelayAndSecurity(t *testing.T) {
	_, echoAP := startUDPEchoPeer(t)

	// 1. First verify SSRF block when AllowLoopbackPeers is false
	ssrfCfg := &TURNConfig{
		Enabled:            true,
		Listen:             "127.0.0.1:0",
		PublicIP:           "127.0.0.1",
		Realm:              "kwikr-test",
		Username:           "user1",
		Password:           "pass1",
		RelayMinPort:       51000,
		RelayMaxPort:       51020,
		MaxAllocations:     8,
		AllocationTTLSec:   600,
		AllowLoopbackPeers: false,
	}
	ssrfSrv, err := NewTURNServer(ssrfCfg)
	if err != nil {
		t.Fatalf("NewTURNServer ssrf: %v", err)
	}
	defer ssrfSrv.Close()

	c1, err := net.DialUDP("udp", nil, ssrfSrv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	// STUN Binding Request
	bTx := randTxID()
	bReq := newSTUNBuilder(stunBindingReq, bTx)
	bReq.addFingerprint()
	bResp := sendAndReadSTUN(t, c1, bReq.bytes())
	if bResp.typ != stunBindingResp {
		t.Fatalf("expected Binding Success 0x0101, got 0x%04x", bResp.typ)
	}
	xm, ok := bResp.firstAttr(attrXorMappedAddr)
	if !ok {
		t.Fatal("missing XOR-MAPPED-ADDRESS")
	}
	mappedAP, err := decodeXorAddr(xm.val, bResp.txID)
	if err != nil || !mappedAP.Addr().IsLoopback() {
		t.Fatalf("unexpected mapped addr: %v %v", mappedAP, err)
	}

	// Unauthenticated Allocate -> 401 with REALM + NONCE
	aTx := randTxID()
	aReq := newSTUNBuilder(turnAllocateReq, aTx)
	aReq.addAttr(attrRequestedTransport, []byte{turnTransportUDP, 0, 0, 0})
	aErr := sendAndReadSTUN(t, c1, aReq.bytes())
	if aErr.typ != turnAllocateErr || stunErrCode(aErr) != 401 {
		t.Fatalf("expected 401 Allocate error, got 0x%04x code=%d", aErr.typ, stunErrCode(aErr))
	}
	realmAttr, _ := aErr.firstAttr(attrRealm)
	nonceAttr, _ := aErr.firstAttr(attrNonce)
	if string(realmAttr.val) != "kwikr-test" || len(nonceAttr.val) == 0 {
		t.Fatalf("missing realm/nonce in 401 response")
	}

	// Wrong password Allocate -> 401
	badTx := randTxID()
	badReq := newSTUNBuilder(turnAllocateReq, badTx)
	badReq.addAttr(attrRequestedTransport, []byte{turnTransportUDP, 0, 0, 0})
	badReq.addAttr(attrUsername, []byte("user1"))
	badReq.addAttr(attrRealm, realmAttr.val)
	badReq.addAttr(attrNonce, nonceAttr.val)
	badReq.addIntegrity(longTermKey("user1", "kwikr-test", "wrong-password"))
	badReq.addFingerprint()
	badResp := sendAndReadSTUN(t, c1, badReq.bytes())
	if stunErrCode(badResp) != 401 {
		t.Fatalf("expected 401 for wrong password, got %d", stunErrCode(badResp))
	}

	// Valid Allocate with trailing FINGERPRINT -> 200
	ltKey := longTermKey("user1", "kwikr-test", "pass1")
	okTx := randTxID()
	okReq := newSTUNBuilder(turnAllocateReq, okTx)
	okReq.addAttr(attrRequestedTransport, []byte{turnTransportUDP, 0, 0, 0})
	okReq.addAttr(attrUsername, []byte("user1"))
	okReq.addAttr(attrRealm, realmAttr.val)
	okReq.addAttr(attrNonce, nonceAttr.val)
	okReq.addIntegrity(ltKey)
	okReq.addFingerprint()
	okResp := sendAndReadSTUN(t, c1, okReq.bytes())
	if okResp.typ != turnAllocateResp {
		t.Fatalf("expected Allocate Success, got 0x%04x code=%d", okResp.typ, stunErrCode(okResp))
	}
	xr, ok := okResp.firstAttr(attrXorRelayedAddr)
	if !ok {
		t.Fatal("missing XOR-RELAYED-ADDRESS")
	}
	relayedAP, err := decodeXorAddr(xr.val, okResp.txID)
	if err != nil || int(relayedAP.Port()) < 51000 || int(relayedAP.Port()) > 51020 {
		t.Fatalf("unexpected relayed addr: %v %v", relayedAP, err)
	}

	// Idempotent Allocate retry with same TxID -> 200 same relayed port
	retryResp := sendAndReadSTUN(t, c1, okReq.bytes())
	if retryResp.typ != turnAllocateResp {
		t.Fatalf("expected idempotent 200 on duplicate TxID, got 0x%04x code=%d", retryResp.typ, stunErrCode(retryResp))
	}

	// CreatePermission to loopback MUST be 403 Forbidden when AllowLoopbackPeers=false
	cpTx := randTxID()
	cpReq := newSTUNBuilder(turnCreatePermReq, cpTx)
	cpReq.addAttr(attrXorPeerAddr, encodeXorAddr(echoAP, cpTx))
	cpReq.addAttr(attrUsername, []byte("user1"))
	cpReq.addAttr(attrRealm, realmAttr.val)
	cpReq.addAttr(attrNonce, nonceAttr.val)
	cpReq.addIntegrity(ltKey)
	cpReq.addFingerprint()
	cpResp := sendAndReadSTUN(t, c1, cpReq.bytes())
	if cpResp.typ != turnCreatePermErr || stunErrCode(cpResp) != 403 {
		t.Fatalf("expected 403 SSRF block on loopback CreatePermission, got 0x%04x code=%d", cpResp.typ, stunErrCode(cpResp))
	}

	// 2. Full relay test with AllowLoopbackPeers=true and SharedSecret ephemeral credentials
	cfg := DefaultConfig()
	cfg.PublicDir = t.TempDir()
	cfg.TURN = TURNConfig{
		Enabled:            true,
		Listen:             "127.0.0.1:0",
		PublicIP:           "127.0.0.1",
		Realm:              "kwikr-edge-test",
		SharedSecret:       "super-secret-turn-key",
		RelayMinPort:       51100,
		RelayMaxPort:       51120,
		MaxAllocations:     8,
		AllocationTTLSec:   600,
		AllowLoopbackPeers: true,
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer with TURN: %v", err)
	}
	defer srv.turnSrv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Verify /api/health reports TURN capability without leaking secret
	hResp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&health)
	_ = hResp.Body.Close()
	caps, _ := health["capabilities"].(map[string]any)
	if caps["turn"] != true || health["turnRealm"] != "kwikr-edge-test" {
		t.Fatalf("unexpected health turn info: %#v", health)
	}
	if _, leaked := health["sharedSecret"]; leaked {
		t.Fatal("sharedSecret leaked in /api/health")
	}

	// Ephemeral TURN REST credential
	expUser := fmt.Sprintf("%d:alice", time.Now().Unix()+300)
	hm := hmac.New(sha1.New, []byte("super-secret-turn-key"))
	_, _ = hm.Write([]byte(expUser))
	ephPass := base64.StdEncoding.EncodeToString(hm.Sum(nil))
	ephKey := longTermKey(expUser, "kwikr-edge-test", ephPass)

	c2, err := net.DialUDP("udp", nil, srv.turnSrv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// Get nonce
	t0 := randTxID()
	r0 := newSTUNBuilder(turnAllocateReq, t0)
	r0.addAttr(attrRequestedTransport, []byte{turnTransportUDP, 0, 0, 0})
	e0 := sendAndReadSTUN(t, c2, r0.bytes())
	n2, _ := e0.firstAttr(attrNonce)

	// Allocate with ephemeral credentials
	t1 := randTxID()
	r1 := newSTUNBuilder(turnAllocateReq, t1)
	r1.addAttr(attrRequestedTransport, []byte{turnTransportUDP, 0, 0, 0})
	r1.addAttr(attrUsername, []byte(expUser))
	r1.addAttr(attrRealm, []byte("kwikr-edge-test"))
	r1.addAttr(attrNonce, n2.val)
	r1.addIntegrity(ephKey)
	r1.addFingerprint()
	resp1 := sendAndReadSTUN(t, c2, r1.bytes())
	if resp1.typ != turnAllocateResp {
		t.Fatalf("ephemeral Allocate failed: 0x%04x code=%d", resp1.typ, stunErrCode(resp1))
	}

	// CreatePermission for echo peer
	t2 := randTxID()
	r2 := newSTUNBuilder(turnCreatePermReq, t2)
	r2.addAttr(attrXorPeerAddr, encodeXorAddr(echoAP, t2))
	r2.addAttr(attrUsername, []byte(expUser))
	r2.addAttr(attrRealm, []byte("kwikr-edge-test"))
	r2.addAttr(attrNonce, n2.val)
	r2.addIntegrity(ephKey)
	r2.addFingerprint()
	resp2 := sendAndReadSTUN(t, c2, r2.bytes())
	if resp2.typ != turnCreatePermResp {
		t.Fatalf("CreatePermission failed: 0x%04x code=%d", resp2.typ, stunErrCode(resp2))
	}

	// Send Indication <-> Data Indication relay test
	indPayload := []byte("turn-send-data-indication-echo!")
	t3 := randTxID()
	sInd := newSTUNBuilder(turnSendInd, t3)
	sInd.addAttr(attrXorPeerAddr, encodeXorAddr(echoAP, t3))
	sInd.addAttr(attrData, indPayload)
	dInd := sendAndReadSTUN(t, c2, sInd.bytes())
	if dInd.typ != turnDataInd {
		t.Fatalf("expected Data Indication 0x0017, got 0x%04x", dInd.typ)
	}
	gotData, _ := dInd.firstAttr(attrData)
	if !bytes.Equal(gotData.val, indPayload) {
		t.Fatalf("Data Indication payload mismatch: got %q", gotData.val)
	}

	// ChannelBind 0x4000 + ChannelData bidirectional relay test
	t4 := randTxID()
	cbReq := newSTUNBuilder(turnChannelBindReq, t4)
	var cnVal [4]byte
	binary.BigEndian.PutUint16(cnVal[0:2], 0x4000)
	cbReq.addAttr(attrChannelNumber, cnVal[:])
	cbReq.addAttr(attrXorPeerAddr, encodeXorAddr(echoAP, t4))
	cbReq.addAttr(attrUsername, []byte(expUser))
	cbReq.addAttr(attrRealm, []byte("kwikr-edge-test"))
	cbReq.addAttr(attrNonce, n2.val)
	cbReq.addIntegrity(ephKey)
	cbReq.addFingerprint()
	cbResp := sendAndReadSTUN(t, c2, cbReq.bytes())
	if cbResp.typ != turnChannelBindResp {
		t.Fatalf("ChannelBind failed: 0x%04x code=%d", cbResp.typ, stunErrCode(cbResp))
	}

	cdPayload := []byte("fast-channel-data-udp-relay!")
	cdPkt := make([]byte, 4+len(cdPayload))
	binary.BigEndian.PutUint16(cdPkt[0:2], 0x4000)
	binary.BigEndian.PutUint16(cdPkt[2:4], uint16(len(cdPayload)))
	copy(cdPkt[4:], cdPayload)
	if _, err := c2.Write(cdPkt); err != nil {
		t.Fatal(err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	cdBuf := make([]byte, 1024)
	n, err := c2.Read(cdBuf)
	if err != nil {
		t.Fatalf("read ChannelData echo: %v", err)
	}
	if n < 4+len(cdPayload) || binary.BigEndian.Uint16(cdBuf[0:2]) != 0x4000 || !bytes.Equal(cdBuf[4:n], cdPayload) {
		t.Fatalf("ChannelData echo mismatch: n=%d got=%x", n, cdBuf[:n])
	}

	// Refresh Lifetime=300
	t5 := randTxID()
	refReq := newSTUNBuilder(turnRefreshReq, t5)
	refReq.addUint32(attrLifetime, 300)
	refReq.addAttr(attrUsername, []byte(expUser))
	refReq.addAttr(attrRealm, []byte("kwikr-edge-test"))
	refReq.addAttr(attrNonce, n2.val)
	refReq.addIntegrity(ephKey)
	refReq.addFingerprint()
	refResp := sendAndReadSTUN(t, c2, refReq.bytes())
	if refResp.typ != turnRefreshResp {
		t.Fatalf("Refresh failed: 0x%04x code=%d", refResp.typ, stunErrCode(refResp))
	}

	// Refresh Lifetime=0 destroys allocation
	t6 := randTxID()
	delReq := newSTUNBuilder(turnRefreshReq, t6)
	delReq.addUint32(attrLifetime, 0)
	delReq.addAttr(attrUsername, []byte(expUser))
	delReq.addAttr(attrRealm, []byte("kwikr-edge-test"))
	delReq.addAttr(attrNonce, n2.val)
	delReq.addIntegrity(ephKey)
	delReq.addFingerprint()
	delResp := sendAndReadSTUN(t, c2, delReq.bytes())
	if delResp.typ != turnRefreshResp {
		t.Fatalf("Delete Refresh failed: 0x%04x", delResp.typ)
	}
	ltAttr, _ := delResp.firstAttr(attrLifetime)
	if len(ltAttr.val) != 4 || binary.BigEndian.Uint32(ltAttr.val) != 0 {
		t.Fatalf("expected lifetime=0 after delete refresh")
	}

	// Subsequent ChannelData must NOT relay
	if _, err := c2.Write(cdPkt); err != nil {
		t.Fatal(err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := c2.Read(cdBuf); err == nil {
		t.Fatalf("expected no relay after Lifetime=0, got %d bytes", n)
	}
}

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestEdgeGrantsFunnelAndShell(t *testing.T) {
	// Local upstream HTTP service for KTP Funnel
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "" || r.Header.Get("X-Kwikr-Token") != "" {
			http.Error(w, "token leaked upstream", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "edge-funnel-ok:"+r.URL.Path)
	}))
	defer upstream.Close()

	// Local TCP echo server for KTP Shell (/ktp-ssh)
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cfg := DefaultConfig()
	cfg.EdgePeer.Enabled = false
	cfg.PublicDir = ""
	cfg.Grants = []Grant{
		{ID: "funnel-only", Secret: "tok-funnel", Scopes: []string{"funnel"}},
		{ID: "ssh-only", Secret: "tok-ssh", Scopes: []string{"ssh"}},
		{
			ID:        "expired",
			Secret:    "tok-expired",
			Scopes:    []string{"*"},
			ExpiresAt: time.Now().Add(-time.Hour).Format(time.RFC3339),
		},
	}
	cfg.Funnels = []FunnelRule{
		{Name: "app", Target: upstream.URL},
	}
	cfg.SSHTargets = []SSHTarget{
		{Name: "box", Addr: echoLn.Addr().String()},
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /api/grants returns masked metadata only (never secrets)
	resp, err := http.Get(ts.URL + "/api/grants")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth /api/grants, got %d", resp.StatusCode)
	}
	resp, err = http.Get(ts.URL + "/api/grants?token=tok-funnel")
	if err != nil {
		t.Fatal(err)
	}
	rawGrants, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/grants, got %d", resp.StatusCode)
	}
	if strings.Contains(string(rawGrants), "tok-funnel") || strings.Contains(string(rawGrants), "tok-ssh") {
		t.Fatalf("/api/grants leaked grant secret: %s", string(rawGrants))
	}

	// 2. Funnel ACL enforcement + prefix/token stripping
	for _, tok := range []string{"", "tok-expired", "tok-ssh"} {
		u := ts.URL + "/ktp-funnel/app/ping"
		if tok != "" {
			u += "?token=" + tok
		}
		r, err := http.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("funnel tok=%q expected 401, got %d", tok, r.StatusCode)
		}
	}
	r, err := http.Get(ts.URL + "/ktp-funnel/app/ping?token=tok-funnel")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || string(body) != "edge-funnel-ok:/ping" {
		t.Fatalf("unexpected funnel response: %d %q", r.StatusCode, string(body))
	}

	// 3. Health advertises grants/funnel/ssh without leaking internal SSH address
	hr, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	rawHealth, _ := io.ReadAll(hr.Body)
	_ = hr.Body.Close()
	if strings.Contains(string(rawHealth), echoLn.Addr().String()) {
		t.Fatalf("/api/health leaked internal SSH address: %s", string(rawHealth))
	}
	var h struct {
		Capabilities map[string]bool `json:"capabilities"`
		GrantsCount  int             `json:"grantsCount"`
		Funnels      []string        `json:"funnels"`
		SSHTargets   []string        `json:"sshTargets"`
	}
	if err := json.Unmarshal(rawHealth, &h); err != nil {
		t.Fatal(err)
	}
	if !h.Capabilities["grants"] || !h.Capabilities["funnel"] || !h.Capabilities["ssh"] || h.GrantsCount != 3 {
		t.Fatalf("unexpected health capabilities: %+v", h)
	}

	// 4. KTP Shell (/ktp-ssh) E2EE echo with dir-v1 directional keys + grant binding
	addr := strings.TrimPrefix(ts.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)
	req := "GET /ktp-ssh?token=tok-ssh HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "101 Switching Protocols") {
		t.Fatalf("ws upgrade failed: %v %q", err, string(buf[:n]))
	}
	// Minimal raw WS helper for server-side verification
	sendWS := func(payload []byte) {
		var mask [4]byte
		_, _ = rand.Read(mask[:])
		var hdr []byte
		if len(payload) < 126 {
			hdr = []byte{0x82, byte(0x80 | len(payload))}
		} else {
			hdr = []byte{0x82, 0x80 | 126, byte(len(payload) >> 8), byte(len(payload))}
		}
		out := append(hdr, mask[:]...)
		for i, b := range payload {
			out = append(out, b^mask[i&3])
		}
		_, _ = conn.Write(out)
	}
	readWS := func() []byte {
		var h [2]byte
		if _, err := io.ReadFull(conn, h[:]); err != nil {
			t.Fatal(err)
		}
		l := int(h[1] & 0x7f)
		if l == 126 {
			var ext [2]byte
			_, _ = io.ReadFull(conn, ext[:])
			l = int(ext[0])<<8 | int(ext[1])
		}
		out := make([]byte, l)
		if _, err := io.ReadFull(conn, out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	cPriv, cJWK, err := GenerateECDHKey()
	if err != nil {
		t.Fatal(err)
	}
	var hb strings.Builder
	_ = WriteExitJSON(&hb, ExitMsgHello, ExitHello{PubKey: cJWK, Target: "box", KeyMode: "dir-v1"})
	sendWS([]byte(hb.String()))

	readyRaw := readWS()
	var ready ExitReady
	if err := ReadExitJSON(strings.NewReader(string(readyRaw)), ExitMsgReady, &ready); err != nil {
		t.Fatalf("read ready failed: %v", err)
	}
	if !ready.OK || ready.KeyMode != "dir-v1" {
		t.Fatalf("unexpected ready: %+v", ready)
	}
	c2sKey, s2cKey, _, err := DeriveDirectionalSession(cPriv, ready.PubKey, "tok-ssh")
	if err != nil {
		t.Fatal(err)
	}
	txSC, _ := NewSessionCipher(c2sKey)
	rxSC, _ := NewSessionCipher(s2cKey)

	var db strings.Builder
	if err := WriteExitDataFrameCipher(&db, txSC, NewTxID(), 1, NewCounterNonce(), []byte("hello-edge-ssh")); err != nil {
		t.Fatal(err)
	}
	sendWS([]byte(db.String()))

	respRaw := readWS()
	got, err := ReadExitDataFrameCipher(strings.NewReader(string(respRaw)), rxSC)
	if err != nil {
		t.Fatalf("decrypt server frame failed: %v", err)
	}
	if string(got) != "hello-edge-ssh" {
		t.Fatalf("ssh echo mismatch: got %q", string(got))
	}
}

func TestCompanionParity(t *testing.T) {
	a, errA := os.ReadFile("../companion/kwikr-companion.py")
	b, errB := os.ReadFile("../public/kwikr-companion.py")
	if errA != nil || errB != nil {
		t.Skipf("companion files not both present (%v, %v)", errA, errB)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("drift detected: companion/kwikr-companion.py differs from public/kwikr-companion.py")
	}
}

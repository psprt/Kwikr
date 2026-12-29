package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func dialTestWS(t *testing.T, rawURL string) *testWSClient {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse ws url: %v", err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", u.Host, err)
	}
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	reqPath := u.RequestURI()
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		reqPath, u.Host, wsKey,
	)
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		t.Fatalf("write upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		_ = conn.Close()
		t.Fatalf("bad upgrade status: %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			t.Fatalf("read headers: %v", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &testWSClient{conn: conn, br: br}
}

type testWSClient struct {
	conn net.Conn
	br   *bufio.Reader
}

func (c *testWSClient) close() { _ = c.conn.Close() }

func (c *testWSClient) sendFrame(opcode byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	off := 2
	switch {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n < 65536:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		off = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		off = 10
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[off:off+4], mask[:])
	off += 4
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i&3]
	}
	if _, err := c.conn.Write(hdr[:off]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (c *testWSClient) sendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.sendFrame(0x1, b)
}

func (c *testWSClient) sendBinary(b []byte) error {
	return c.sendFrame(0x2, b)
}

func (c *testWSClient) readMsg(timeout time.Duration) (isBinary bool, payload []byte, err error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, nil, err
	}
	opcode := hdr[0] & 0x0f
	ln := uint64(hdr[1] & 0x7f)
	switch ln {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, nil, err
		}
		ln = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, nil, err
		}
		ln = binary.BigEndian.Uint64(ext[:])
	}
	data := make([]byte, ln)
	if ln > 0 {
		if _, err := io.ReadFull(c.br, data); err != nil {
			return false, nil, err
		}
	}
	if opcode == 0x8 {
		return false, nil, io.EOF
	}
	return opcode == 0x2, data, nil
}

func TestGatewayHealthAuthProxyTCPAndWOL(t *testing.T) {
	// Start local UDP listener for WOL verification
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()
	wolPort := udpLn.LocalAddr().(*net.UDPAddr).Port

	// Start local TCP echo server
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpPort := tcpLn.Addr().(*net.TCPAddr).Port

	// Start local HTTP upstream for proxy test
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("ETag", `"abc123"`)
		_, _ = io.WriteString(w, "upstream:"+r.Method+":"+r.Header.Get("Authorization"))
	}))
	defer upstream.Close()

	// Create edge server with authToken and default SSRF settings first
	cfg := DefaultConfig()
	cfg.AuthToken = "secret-token-42"
	cfg.PublicDir = t.TempDir()
	cfg.EdgePeer.DriveDir = t.TempDir()
	cfg.WOLHosts = []WOLHost{
		{Name: "lab-pc", MAC: "11:22:33:44:55:66", Broadcast: "127.0.0.1", Port: wolPort},
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /api/health
	resp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || health["edge"] != true || health["authRequired"] != true {
		t.Fatalf("unexpected health response: %d %#v", resp.StatusCode, health)
	}

	// 2. /api/wol unauthorized vs authorized
	rNoAuth, _ := http.Post(ts.URL+"/api/wol", "application/json", strings.NewReader(`{"name":"lab-pc"}`))
	_ = rNoAuth.Body.Close()
	if rNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/wol without token, got %d", rNoAuth.StatusCode)
	}
	reqWOL, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/wol", strings.NewReader(`{"name":"lab-pc"}`))
	reqWOL.Header.Set("Authorization", "Bearer secret-token-42")
	rWOL, err := http.DefaultClient.Do(reqWOL)
	if err != nil {
		t.Fatal(err)
	}
	_ = rWOL.Body.Close()
	if rWOL.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/wol, got %d", rWOL.StatusCode)
	}
	_ = udpLn.SetReadDeadline(time.Now().Add(2 * time.Second))
	pktBuf := make([]byte, 128)
	n, _, err := udpLn.ReadFromUDP(pktBuf)
	if err != nil || n != 102 {
		t.Fatalf("expected 102-byte WOL packet, got n=%d err=%v", n, err)
	}

	// 3. SSRF blocking on /api/proxy (loopback blocked by default)
	proxyReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/proxy?url="+url.QueryEscape(upstream.URL), nil)
	proxyReq.Header.Set("X-Kwikr-Token", "secret-token-42")
	pResp, err := http.DefaultClient.Do(proxyReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 SSRF block on loopback proxy, got %d", pResp.StatusCode)
	}

	// 4. SSRF blocking on /tcp (loopback blocked by default)
	tcResp, err := http.Get(fmt.Sprintf("%s/tcp?host=127.0.0.1&port=%d&token=secret-token-42", ts.URL, tcpPort))
	if err != nil {
		t.Fatal(err)
	}
	_ = tcResp.Body.Close()
	if tcResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 SSRF block on loopback /tcp, got %d", tcResp.StatusCode)
	}

	// 5. Enable loopback explicitly and verify both /api/proxy and /tcp echo bridge work
	cfg.AllowLoopbackTCP = true
	cfg.AllowPrivateProxy = true

	proxyReq2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/proxy?url="+url.QueryEscape(upstream.URL), nil)
	proxyReq2.Header.Set("X-Kwikr-Token", "secret-token-42")
	proxyReq2.Header.Set("X-Kwikr-Auth", "Basic dGVzdA==")
	pResp2, err := http.DefaultClient.Do(proxyReq2)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(pResp2.Body)
	_ = pResp2.Body.Close()
	if pResp2.StatusCode != http.StatusOK || string(body) != "upstream:GET:Basic dGVzdA==" {
		t.Fatalf("proxy echo mismatch: %d %q", pResp2.StatusCode, string(body))
	}

	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + fmt.Sprintf("/tcp?host=127.0.0.1&port=%d&token=secret-token-42", tcpPort)
	ws := dialTestWS(t, wsURL)
	defer ws.close()
	msg := []byte("hello-over-kwikr-tcp-bridge")
	if err := ws.sendBinary(msg); err != nil {
		t.Fatal(err)
	}
	isBin, echoed, err := ws.readMsg(2 * time.Second)
	if err != nil || !isBin || !bytes.Equal(echoed, msg) {
		t.Fatalf("tcp bridge echo failed: bin=%v got=%q err=%v", isBin, echoed, err)
	}
}

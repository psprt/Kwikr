package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	SSHPath = "/ktp-ssh"

	ExitMsgHello byte = 0x01
	ExitMsgReady byte = 0x02
	ExitMsgData  byte = 0x03

	maxExitHandshakeJSON = 16 * 1024
	maxExitFrameBytes    = 4 * 1024 * 1024
)

var sshBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// SSHTarget declares a named internal SSH/TCP endpoint accessible via /ktp-ssh.
type SSHTarget struct {
	Name string `json:"name"`
	Addr string `json:"addr"` // e.g. "127.0.0.1:22"
}

func (t *SSHTarget) normalize() error {
	t.Name = strings.TrimSpace(t.Name)
	t.Addr = strings.TrimSpace(t.Addr)
	if t.Name == "" {
		return fmt.Errorf("kwikr-edge: ssh target name is required")
	}
	if _, _, err := net.SplitHostPort(t.Addr); err != nil {
		return fmt.Errorf("kwikr-edge: ssh target %q invalid addr %q: %w", t.Name, t.Addr, err)
	}
	return nil
}

type ExitHello struct {
	PubKey  map[string]any `json:"pubKey"`
	Target  string         `json:"target,omitempty"`
	Network string         `json:"network,omitempty"`
	KeyMode string         `json:"keyMode,omitempty"` // "dir-v1" enables separated C2S/S2C HKDF keys
}

type ExitReady struct {
	OK      bool           `json:"ok"`
	PubKey  map[string]any `json:"pubKey,omitempty"`
	SAS     string         `json:"sas,omitempty"`
	KeyMode string         `json:"keyMode,omitempty"`
	Error   string         `json:"error,omitempty"`
}

func WriteExitJSON(w io.Writer, msgType byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > maxExitHandshakeJSON {
		return errors.New("ktp handshake payload too large")
	}
	buf := make([]byte, 3+len(raw))
	buf[0] = msgType
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(raw)))
	copy(buf[3:], raw)
	_, err = w.Write(buf)
	return err
}

func ReadExitJSON(r io.Reader, wantType byte, out any) error {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != wantType {
		return fmt.Errorf("ktp: expected msg type 0x%02x, got 0x%02x", wantType, hdr[0])
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	if n <= 0 || n > maxExitHandshakeJSON {
		return fmt.Errorf("ktp: invalid handshake length %d", n)
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func WriteExitDataFrameCipher(w io.Writer, sc *SessionCipher, txID string, seq uint32, nonce *CounterNonce, plain []byte) error {
	frame, err := sc.EncryptFrame(FrameChunk, 0, txID, seq, nonce, plain)
	if err != nil {
		return err
	}
	buf := make([]byte, 5+len(frame))
	buf[0] = ExitMsgData
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(frame)))
	copy(buf[5:], frame)
	_, err = w.Write(buf)
	return err
}

func ReadExitDataFrameCipher(r io.Reader, sc *SessionCipher) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != ExitMsgData {
		return nil, fmt.Errorf("ktp: unexpected frame type 0x%02x", hdr[0])
	}
	n := int(binary.BigEndian.Uint32(hdr[1:5]))
	if n <= HeaderLen || n > maxExitFrameBytes {
		return nil, fmt.Errorf("ktp: invalid encrypted frame length %d", n)
	}
	enc := make([]byte, n)
	if _, err := io.ReadFull(r, enc); err != nil {
		return nil, err
	}
	dec, err := sc.DecryptFrame(enc)
	if err != nil {
		return nil, err
	}
	return dec.Plain, nil
}

type wsBinaryReader struct {
	ws  *WSConn
	buf bytes.Buffer
}

func (r *wsBinaryReader) Read(p []byte) (int, error) {
	if r.buf.Len() > 0 {
		return r.buf.Read(p)
	}
	_, data, err := r.ws.ReadMessage()
	if err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, nil
	}
	r.buf.Write(data)
	return r.buf.Read(p)
}

type wsBinaryWriter struct {
	ws *WSConn
}

func (w *wsBinaryWriter) Write(p []byte) (int, error) {
	if err := w.ws.SendBinary(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *Server) handleSSH(w http.ResponseWriter, r *http.Request) {
	if len(s.sshTargets) == 0 {
		http.Error(w, "ktp shell disabled (no sshTargets configured)", http.StatusForbidden)
		return
	}
	grant, ok := s.authorize(r, "ssh")
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	ws, err := UpgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer ws.Close(1000, "")

	_ = ws.conn.SetDeadline(time.Now().Add(10 * time.Second))
	wsR := &wsBinaryReader{ws: ws}
	wsW := &wsBinaryWriter{ws: ws}

	var hello ExitHello
	if err := ReadExitJSON(wsR, ExitMsgHello, &hello); err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "invalid handshake: " + err.Error()})
		return
	}
	targetAddr, ok := s.sshTargets[strings.TrimSpace(hello.Target)]
	if !ok {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: fmt.Sprintf("unknown ssh target %q", hello.Target)})
		return
	}

	sPriv, sJWK, err := GenerateECDHKey()
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
		return
	}
	var c2sCipher, s2cCipher *SessionCipher
	var sas, respKeyMode string
	if hello.KeyMode == "dir-v1" {
		binding := ""
		if grant != nil {
			binding = grant.Secret
		}
		c2sKey, s2cKey, sCode, derr := DeriveDirectionalSession(sPriv, hello.PubKey, binding)
		if derr != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "ecdh failed: " + derr.Error()})
			return
		}
		c2sCipher, err = NewSessionCipher(c2sKey)
		if err != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
			return
		}
		s2cCipher, err = NewSessionCipher(s2cKey)
		if err != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
			return
		}
		sas = sCode
		respKeyMode = "dir-v1"
	} else {
		aesKey, sCode, derr := DeriveSession(sPriv, hello.PubKey)
		if derr != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "ecdh failed: " + derr.Error()})
			return
		}
		sc, serr := NewSessionCipher(aesKey)
		if serr != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: serr.Error()})
			return
		}
		c2sCipher, s2cCipher = sc, sc
		sas = sCode
	}

	tcpConn, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: fmt.Sprintf("dial %s failed: %v", hello.Target, err)})
		return
	}
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = ws.conn.SetDeadline(time.Time{})

	if err := WriteExitJSON(wsW, ExitMsgReady, ExitReady{
		OK:      true,
		PubKey:  sJWK,
		SAS:     sas,
		KeyMode: respKeyMode,
	}); err != nil {
		_ = tcpConn.Close()
		return
	}

	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			_ = tcpConn.Close()
			_ = ws.Close(1000, "")
		})
	}
	defer teardown()

	txID := NewTxID()
	nonce := NewCounterNonce()
	idleTimeout := 15 * time.Minute

	go func() {
		defer teardown()
		bufPtr := sshBufPool.Get().(*[]byte)
		defer sshBufPool.Put(bufPtr)
		buf := *bufPtr
		var seq uint32
		for {
			_ = tcpConn.SetReadDeadline(time.Now().Add(idleTimeout))
			n, rerr := tcpConn.Read(buf)
			if n > 0 {
				seq++
				if err := WriteExitDataFrameCipher(wsW, s2cCipher, txID, seq, nonce, buf[:n]); err != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	for {
		plain, rerr := ReadExitDataFrameCipher(wsR, c2sCipher)
		if rerr != nil {
			return
		}
		if len(plain) > 0 {
			_ = tcpConn.SetWriteDeadline(time.Now().Add(idleTimeout))
			n := 0
			for n < len(plain) {
				w, werr := tcpConn.Write(plain[n:])
				n += w
				if werr != nil {
					return
				}
			}
		}
	}
}

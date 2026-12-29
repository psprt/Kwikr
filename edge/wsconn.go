package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxPayloadLen = 32 * 1024 * 1024
	wsWriteTimeout  = 30 * time.Second
)

var (
	errWSClosed    = errors.New("websocket closed")
	errWSTooLarge  = errors.New("websocket payload too large")
	errWSBadHeader = errors.New("invalid websocket upgrade request")
)

// WSConn is a minimal, thread-safe RFC 6455 server WebSocket connection.
type WSConn struct {
	conn   net.Conn
	br     *bufio.Reader
	wmu    sync.Mutex
	closed atomic.Bool
	once   sync.Once
}

// UpgradeWebSocket upgrades an HTTP/1.1 request to RFC 6455 WebSocket.
func UpgradeWebSocket(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errWSBadHeader
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errWSBadHeader
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("response writer does not support hijacking")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	h := sha1.New()
	_, _ = h.Write([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	if _, err := conn.Write([]byte(resp)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	return &WSConn{
		conn: conn,
		br:   brw.Reader,
	}, nil
}

// ReadMessage reads a complete WebSocket text or binary message, handling fragmentation and ping/pong.
func (c *WSConn) ReadMessage() (isBinary bool, payload []byte, err error) {
	var fragOpcode byte
	var fragBuf []byte
	var hdr [2]byte
	var ext [8]byte
	var mask [4]byte

	for {
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return false, nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		lenCode := uint64(hdr[1] & 0x7f)

		switch lenCode {
		case 126:
			if _, err := io.ReadFull(c.br, ext[:2]); err != nil {
				return false, nil, err
			}
			lenCode = uint64(binary.BigEndian.Uint16(ext[:2]))
		case 127:
			if _, err := io.ReadFull(c.br, ext[:8]); err != nil {
				return false, nil, err
			}
			lenCode = binary.BigEndian.Uint64(ext[:8])
		}
		if lenCode > wsMaxPayloadLen {
			_ = c.Close(1009, "message too big")
			return false, nil, errWSTooLarge
		}
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return false, nil, err
			}
		}

		data := make([]byte, lenCode)
		if lenCode > 0 {
			if _, err := io.ReadFull(c.br, data); err != nil {
				return false, nil, err
			}
		}
		if masked {
			for i := range data {
				data[i] ^= mask[i&3]
			}
		}

		switch opcode {
		case 0x8: // close
			_ = c.Close(1000, "")
			return false, nil, io.EOF
		case 0x9: // ping
			_ = c.writeFrame(0xA, data)
			continue
		case 0xA: // pong
			continue
		case 0x0: // continuation
			if fragOpcode == 0 {
				continue
			}
			if uint64(len(fragBuf))+uint64(len(data)) > wsMaxPayloadLen {
				_ = c.Close(1009, "message too big")
				return false, nil, errWSTooLarge
			}
			fragBuf = append(fragBuf, data...)
			if fin {
				op := fragOpcode
				out := fragBuf
				fragOpcode = 0
				fragBuf = nil
				return op == 0x2, out, nil
			}
		case 0x1, 0x2: // text, binary
			if fin {
				return opcode == 0x2, data, nil
			}
			fragOpcode = opcode
			fragBuf = data
		default:
			return false, nil, fmt.Errorf("unsupported websocket opcode 0x%x", opcode)
		}
	}
}

func (c *WSConn) writeFrame(opcode byte, payload []byte) error {
	if c.closed.Load() {
		return errWSClosed
	}
	var hdr [10]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	hlen := 2
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n < 65536:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hlen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hlen = 10
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() {
		return errWSClosed
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	if err := writeAll(c.conn, hdr[:hlen]); err != nil {
		return err
	}
	if n > 0 {
		if err := writeAll(c.conn, payload); err != nil {
			return err
		}
	}
	return nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// SendText writes a UTF-8 text frame.
func (c *WSConn) SendText(s string) error {
	return c.writeFrame(0x1, []byte(s))
}

// SendBinary writes a binary frame.
func (c *WSConn) SendBinary(b []byte) error {
	return c.writeFrame(0x2, b)
}

// Close sends a close frame (if possible) and closes the underlying socket.
func (c *WSConn) Close(code uint16, reason string) error {
	var err error
	c.once.Do(func() {
		var payload []byte
		if code >= 1000 {
			r := []byte(reason)
			payload = make([]byte, 2+len(r))
			binary.BigEndian.PutUint16(payload[:2], code)
			copy(payload[2:], r)
		}
		_ = c.writeFrame(0x8, payload)
		c.closed.Store(true)
		err = c.conn.Close()
	})
	return err
}

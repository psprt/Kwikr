package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// ParseMAC parses a 6-byte MAC address separated by ':' or '-'.
func ParseMAC(s string) ([6]byte, error) {
	var out [6]byte
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil {
		return out, fmt.Errorf("invalid MAC %q: %w", s, err)
	}
	if len(hw) != 6 {
		return out, fmt.Errorf("expected 6-byte MAC address, got %d bytes", len(hw))
	}
	copy(out[:], hw)
	return out, nil
}

// BuildMagicPacket constructs the standard 102-byte Wake-on-LAN magic packet.
func BuildMagicPacket(mac [6]byte) [102]byte {
	var pkt [102]byte
	for i := 0; i < 6; i++ {
		pkt[i] = 0xFF
	}
	for i := 0; i < 16; i++ {
		copy(pkt[6+i*6:], mac[:])
	}
	return pkt
}

// SendWOL broadcasts a Wake-on-LAN magic packet over UDP.
func SendWOL(macStr, broadcast string, port int) error {
	mac, err := ParseMAC(macStr)
	if err != nil {
		return err
	}
	if broadcast == "" {
		broadcast = "255.255.255.255"
	}
	if port <= 0 || port > 65535 {
		port = 9
	}
	pkt := BuildMagicPacket(mac)
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", broadcast, port))
	if err != nil {
		return fmt.Errorf("resolve broadcast addr: %w", err)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return fmt.Errorf("dial udp: %w", err)
	}
	defer conn.Close()
	n, err := conn.Write(pkt[:])
	if err != nil {
		return fmt.Errorf("send magic packet: %w", err)
	}
	if n != len(pkt) {
		return errors.New("short write sending magic packet")
	}
	return nil
}

// ResolveWOLHost looks up a configured host by name (case-insensitive) or MAC address.
func ResolveWOLHost(hosts []WOLHost, nameOrMAC string) (WOLHost, bool) {
	q := strings.TrimSpace(nameOrMAC)
	if q == "" {
		return WOLHost{}, false
	}
	normQ := normalizeMACKey(q)
	for _, h := range hosts {
		if strings.EqualFold(strings.TrimSpace(h.Name), q) {
			return h, true
		}
		if normQ != "" && normalizeMACKey(h.MAC) == normQ {
			return h, true
		}
	}
	return WOLHost{}, false
}

func normalizeMACKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, "-", "")
	if len(s) != 12 {
		return ""
	}
	return s
}

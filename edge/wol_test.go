package main

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestBuildMagicPacketAndUDPDelivery(t *testing.T) {
	mac, err := ParseMAC("AA-BB-CC-DD-EE-FF")
	if err != nil {
		t.Fatalf("ParseMAC: %v", err)
	}
	pkt := BuildMagicPacket(mac)
	if len(pkt) != 102 {
		t.Fatalf("expected 102 bytes, got %d", len(pkt))
	}
	for i := 0; i < 6; i++ {
		if pkt[i] != 0xFF {
			t.Fatalf("sync byte %d = 0x%x, want 0xFF", i, pkt[i])
		}
	}
	for i := 0; i < 16; i++ {
		if !bytes.Equal(pkt[6+i*6:6+(i+1)*6], mac[:]) {
			t.Fatalf("MAC repetition %d mismatch", i)
		}
	}

	// Verify live UDP delivery to local ephemeral listener
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.LocalAddr().(*net.UDPAddr).Port

	if err := SendWOL("aa:bb:cc:dd:ee:ff", "127.0.0.1", port); err != nil {
		t.Fatalf("SendWOL: %v", err)
	}
	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, _, err := ln.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP: %v", err)
	}
	if !bytes.Equal(buf[:n], pkt[:]) {
		t.Fatalf("received UDP packet does not match magic packet")
	}

	hosts := []WOLHost{{Name: "Workstation", MAC: "AA:BB:CC:DD:EE:FF", Broadcast: "192.168.8.255", Port: 9}}
	if h, ok := ResolveWOLHost(hosts, "workstation"); !ok || h.Name != "Workstation" {
		t.Fatalf("ResolveWOLHost by name failed")
	}
	if h, ok := ResolveWOLHost(hosts, "aa-bb-cc-dd-ee-ff"); !ok || h.Name != "Workstation" {
		t.Fatalf("ResolveWOLHost by MAC failed")
	}
}

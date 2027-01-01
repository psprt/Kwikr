package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// WOLHost configures a Wake-on-LAN target on the local network.
type WOLHost struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	Broadcast string `json:"broadcast,omitempty"`
	Port      int    `json:"port,omitempty"`
	IP        string `json:"ip,omitempty"`
}

// TLSConfig holds optional TLS certificate/key paths for direct HTTPS/WSS serving.
type TLSConfig struct {
	CertFile string `json:"certFile,omitempty"`
	KeyFile  string `json:"keyFile,omitempty"`
}

// TURNConfig configures the optional built-in pure-Go STUN/TURN (RFC 5389/5766) UDP server.
type TURNConfig struct {
	Enabled            bool   `json:"enabled"`
	Listen             string `json:"listen"`
	PublicIP           string `json:"publicIp,omitempty"`
	PublicHost         string `json:"publicHost,omitempty"`
	Realm              string `json:"realm"`
	Username           string `json:"username,omitempty"`
	Password           string `json:"password,omitempty"`
	SharedSecret       string `json:"sharedSecret,omitempty"`
	RelayMinPort       int    `json:"relayMinPort"`
	RelayMaxPort       int    `json:"relayMaxPort"`
	MaxAllocations     int    `json:"maxAllocations"`
	AllocationTTLSec   int    `json:"allocationTtlSec"`
	AllowLoopbackPeers bool   `json:"allowLoopbackPeers"`
	AllowPrivatePeers  bool   `json:"allowPrivatePeers"`
}

// EdgePeerConfig configures the in-process always-on headless KTP/1 peer.
type EdgePeerConfig struct {
	Enabled         bool     `json:"enabled"`
	Name            string   `json:"name"`
	DeviceID        string   `json:"deviceId"`
	JoinLAN         bool     `json:"joinLan"`
	Spaces          []string `json:"spaces,omitempty"`
	DriveDir        string   `json:"driveDir,omitempty"`
	DriveName       string   `json:"driveName"`
	DriveWritable   bool     `json:"driveWritable"`
	InboxDir        string   `json:"inboxDir,omitempty"`
	AutoAcceptInbox bool     `json:"autoAcceptInbox"`
	MaxUploadBytes  int64    `json:"maxUploadBytes"`
}

// Config is the root configuration for kwikr-edge.
type Config struct {
	Listen            string         `json:"listen"`
	PublicDir         string         `json:"publicDir"`
	AuthToken         string         `json:"authToken,omitempty"`
	TrustProxyHeaders bool           `json:"trustProxyHeaders"`
	LANGroupCIDRs     []string       `json:"lanGroupCidrs"`
	AllowedTCPCIDRs   []string       `json:"allowedTcpCidrs"`
	AllowLoopbackTCP  bool           `json:"allowLoopbackTcp"`
	AllowPrivateProxy bool           `json:"allowPrivateProxy"`
	TLS               TLSConfig      `json:"tls"`
	TURN              TURNConfig     `json:"turn"`
	EdgePeer          EdgePeerConfig `json:"edgePeer"`
	Grants            []Grant        `json:"grants,omitempty"`
	Funnels           []FunnelRule   `json:"funnels,omitempty"`
	SSHTargets        []SSHTarget    `json:"sshTargets,omitempty"`
	WOLHosts          []WOLHost      `json:"wolHosts,omitempty"`

	lanPrefixes        []netip.Prefix
	allowedTCPPrefixes []netip.Prefix
}

// DefaultConfig returns sensible, secure defaults for local and OpenWrt usage.
func DefaultConfig() *Config {
	return &Config{
		Listen:            ":8787",
		PublicDir:         "../public",
		TrustProxyHeaders: true,
		LANGroupCIDRs: []string{
			"192.168.0.0/16",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"100.64.0.0/10",
			"fc00::/7",
		},
		AllowedTCPCIDRs: []string{
			"192.168.0.0/16",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"100.64.0.0/10",
		},
		AllowLoopbackTCP:  false,
		AllowPrivateProxy: false,
		TURN: TURNConfig{
			Enabled:          false,
			Listen:           ":3478",
			Realm:            "kwikr-edge",
			RelayMinPort:     50000,
			RelayMaxPort:     50100,
			MaxAllocations:   64,
			AllocationTTLSec: 600,
		},
		EdgePeer: EdgePeerConfig{
			Enabled:         true,
			Name:            "Kwikr Edge",
			DeviceID:        "kwikr-edge-node",
			JoinLAN:         true,
			DriveName:       "Home Drive",
			DriveWritable:   true,
			AutoAcceptInbox: true,
			MaxUploadBytes:  2 << 30, // 2 GiB
		},
	}
}

// LoadConfig reads a JSON configuration file over DefaultConfig and normalizes it.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Normalize validates CIDRs and populates derived defaults.
func (c *Config) Normalize() error {
	if c.Listen == "" {
		c.Listen = ":8787"
	}
	if c.EdgePeer.Name == "" {
		c.EdgePeer.Name = "Kwikr Edge"
	}
	if c.EdgePeer.DeviceID == "" {
		c.EdgePeer.DeviceID = "kwikr-edge-node"
	}
	if c.EdgePeer.DriveName == "" {
		c.EdgePeer.DriveName = "Home Drive"
	}
	if c.EdgePeer.MaxUploadBytes <= 0 {
		c.EdgePeer.MaxUploadBytes = 2 << 30
	}
	if c.EdgePeer.DriveDir != "" {
		if abs, err := filepath.Abs(c.EdgePeer.DriveDir); err == nil {
			c.EdgePeer.DriveDir = abs
		}
	}
	if c.EdgePeer.InboxDir == "" && c.EdgePeer.DriveDir != "" {
		c.EdgePeer.InboxDir = filepath.Join(c.EdgePeer.DriveDir, "Inbox")
	} else if c.EdgePeer.InboxDir != "" {
		if abs, err := filepath.Abs(c.EdgePeer.InboxDir); err == nil {
			c.EdgePeer.InboxDir = abs
		}
	}
	if c.PublicDir != "" {
		if abs, err := filepath.Abs(c.PublicDir); err == nil {
			c.PublicDir = abs
		}
	}

	c.lanPrefixes = nil
	for _, s := range c.LANGroupCIDRs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("invalid lanGroupCidrs entry %q: %w", s, err)
		}
		c.lanPrefixes = append(c.lanPrefixes, p)
	}

	c.allowedTCPPrefixes = nil
	for _, s := range c.AllowedTCPCIDRs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("invalid allowedTcpCidrs entry %q: %w", s, err)
		}
		c.allowedTCPPrefixes = append(c.allowedTCPPrefixes, p)
	}

	for i := range c.WOLHosts {
		if c.WOLHosts[i].Broadcast == "" {
			c.WOLHosts[i].Broadcast = "255.255.255.255"
		}
		if c.WOLHosts[i].Port <= 0 || c.WOLHosts[i].Port > 65535 {
			c.WOLHosts[i].Port = 9
		}
	}

	for i := range c.Grants {
		if err := c.Grants[i].normalize(); err != nil {
			return err
		}
	}
	for i := range c.Funnels {
		if err := c.Funnels[i].normalize(); err != nil {
			return err
		}
	}
	for i := range c.SSHTargets {
		if err := c.SSHTargets[i].normalize(); err != nil {
			return err
		}
	}

	if c.TURN.Listen == "" {
		c.TURN.Listen = ":3478"
	}
	if c.TURN.Realm == "" {
		c.TURN.Realm = "kwikr-edge"
	}
	if c.TURN.RelayMinPort == 0 {
		c.TURN.RelayMinPort = 50000
	}
	if c.TURN.RelayMaxPort == 0 {
		c.TURN.RelayMaxPort = 50100
	}
	if c.TURN.MaxAllocations <= 0 {
		c.TURN.MaxAllocations = 64
	}
	if c.TURN.AllocationTTLSec <= 0 {
		c.TURN.AllocationTTLSec = 600
	}
	if c.TURN.AllocationTTLSec > 3600 {
		c.TURN.AllocationTTLSec = 3600
	}
	if c.TURN.Enabled {
		if c.TURN.RelayMinPort < 1024 || c.TURN.RelayMaxPort > 65535 || c.TURN.RelayMinPort > c.TURN.RelayMaxPort {
			return fmt.Errorf("invalid turn relay port range %d-%d (must be within 1024-65535)", c.TURN.RelayMinPort, c.TURN.RelayMaxPort)
		}
		hasStatic := c.TURN.Username != "" && c.TURN.Password != ""
		hasSecret := c.TURN.SharedSecret != ""
		if !hasStatic && !hasSecret {
			return fmt.Errorf("turn enabled without credentials: set turn.username+turn.password or turn.sharedSecret")
		}
		if c.TURN.PublicIP != "" {
			if _, err := netip.ParseAddr(strings.TrimSpace(c.TURN.PublicIP)); err != nil {
				return fmt.Errorf("invalid turn.publicIp %q: %w", c.TURN.PublicIP, err)
			}
		}
	}
	return nil
}

// IsLANIP reports whether addr belongs to the configured unified LAN group.
func (c *Config) IsLANIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range c.lanPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsBlockedMetadataOrLoopback blocks loopback, unspecified, multicast, and cloud/link-local metadata IPs.
func IsBlockedMetadataOrLoopback(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	// Cloud metadata (169.254.0.0/16 is already link-local, also explicitly guard Alibaba 100.100.100.200)
	if addr == netip.MustParseAddr("100.100.100.200") {
		return true
	}
	return false
}

// IsAllowedTCP reports whether addr is permitted for the /tcp WebSocket bridge.
func (c *Config) IsAllowedTCP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if c.AllowLoopbackTCP && addr.IsLoopback() {
		return true
	}
	if IsBlockedMetadataOrLoopback(addr) {
		return false
	}
	for _, p := range c.allowedTCPPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsAllowedProxyIP reports whether addr is permitted for /api/proxy egress.
func (c *Config) IsAllowedProxyIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if c.AllowPrivateProxy && addr.IsLoopback() {
		return true
	}
	if IsBlockedMetadataOrLoopback(addr) {
		return false
	}
	if !c.AllowPrivateProxy && (addr.IsPrivate() || isCGNAT(addr)) {
		return false
	}
	return true
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isCGNAT(addr netip.Addr) bool {
	return addr.Is4() && cgnatPrefix.Contains(addr)
}

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

func outboundTransport() *http.Transport {
	return &http.Transport{
		DialContext:       newPublicDial(),
		ForceAttemptHTTP2: true, DisableCompression: true,
		MaxIdleConns: 16, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 45 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	}
}

func newPublicDial() func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	return publicDial(net.DefaultResolver.LookupNetIP, dialer.DialContext)
}

// normalizeHost accepts a DNS name or unscoped IP literal, not a local name.
func normalizeHost(raw string) string {
	if ip, err := netip.ParseAddr(raw); err == nil {
		if ip.Zone() != "" {
			return ""
		}
		return ip.String()
	}
	host := strings.ToLower(strings.TrimSuffix(raw, "."))
	if !dnsName(host) {
		return ""
	}
	return host
}

func nonPublicLiteral(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && !publicAddr(ip)
}

func dnsName(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

// Includes private and special-use destinations that IsGlobalUnicast alone accepts.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func publicAddr(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (!ip.Is4() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, prefix := range blocked {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var (
	errTCPDNS     = errors.New("upstream DNS lookup failed")
	errTCPAddress = errors.New("non-public upstream address")
)

func publicDial(lookup func(context.Context, string, string) ([]netip.Addr, error), dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		host = normalizeHost(host)
		if err != nil || network != "tcp" || host == "" || !validPort(port) {
			return nil, errors.New("upstream address forbidden")
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if ip, err := netip.ParseAddr(host); err == nil {
			if !publicAddr(ip) {
				return nil, errTCPAddress
			}
			return dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		ips, err := lookup(ctx, "ip", host+".")
		if err != nil || len(ips) == 0 {
			return nil, errTCPDNS
		}
		for _, ip := range ips {
			if !publicAddr(ip) {
				return nil, errTCPAddress
			}
		}
		// Dial the validated addresses, never the hostname a second time.
		for _, ip := range ips {
			var conn net.Conn
			conn, err = dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, err
	}
}

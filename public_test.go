package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestUnlistedPublicWebDestination(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "unlisted.example:8080" {
			t.Errorf("wrong upstream authority: %s", r.Host)
		}
		_, _ = io.WriteString(w, "some public origin")
	}))
	defer origin.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "unlisted.example:8080" {
			t.Errorf("wrong target address: %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	}}
	defer transport.CloseIdleConnections()
	h, err := newRelay(testToken, transport)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, relayRequest(t, "http://unlisted.example:8080/", "GET", "", nil))
	if w.Code != 200 || w.Body.String() != "some public origin" {
		t.Fatalf("public origin: %d %q", w.Code, w.Body.String())
	}
}

func TestPublicLiteralDialAndPrivateBoundary(t *testing.T) {
	dialCalls := 0
	dial := publicDial(func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("literal was sent to DNS")
		return nil, nil
	}, func(_ context.Context, network, addr string) (net.Conn, error) {
		dialCalls++
		if (addr != "1.1.1.1:443" && addr != "[2606:4700:4700::1111]:443") || network != "tcp" {
			t.Errorf("unexpected dial: %s %s", network, addr)
		}
		return nil, io.EOF
	})
	for _, addr := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
		if _, err := dial(context.Background(), "tcp", addr); err != io.EOF {
			t.Errorf("public literal %s: %v", addr, err)
		}
	}
	for _, addr := range []string{"169.254.169.254:80", "[::ffff:127.0.0.1]:80", "[fd00:ec2::254]:80", "[2606:4700:4700::1111%eth0]:443"} {
		if _, err := dial(context.Background(), "tcp", addr); err == nil {
			t.Errorf("non-public or scoped literal accepted: %s", addr)
		}
	}
	if dialCalls != 2 {
		t.Fatalf("dial calls: %d", dialCalls)
	}
}

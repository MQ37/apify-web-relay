package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLocalProxyThroughActor(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/through-proxy" {
			t.Errorf("unexpected origin path: %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, "origin over TLS")
	}))
	defer origin.Close()
	h, err := newRelay(testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.tcp = newTCPRelay(tcpLifetime, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "example.com:443" && addr != "1.1.1.1:443" && addr != "[2606:4700:4700::1111]:443" {
			t.Errorf("unexpected upstream: %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	})

	actor := httptest.NewTLSServer(h)
	defer actor.Close()
	c, err := newRelayClient(actor.URL, testToken, "")
	if err != nil {
		t.Fatal(err)
	}
	c.dialer.TLSClientConfig = actor.Client().Transport.(*http.Transport).TLSClientConfig
	for _, mode := range []string{"socks5", "socks5-ipv4", "socks5-ipv6", "http-connect", "connect"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				if socket, err := listener.AcceptTCP(); err == nil {
					command, _, _ := strings.Cut(mode, "-ip")
					c.handleLocal(socket, command, "example.com:443")
				}
			}()
			raw, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
			switch mode {
			case "socks5", "socks5-ipv4", "socks5-ipv6":
				talk := func(send, want []byte) {
					t.Helper()
					if _, err := raw.Write(send); err != nil {
						t.Fatal(err)
					}
					got := make([]byte, len(want))
					if _, err := io.ReadFull(raw, got); err != nil || !bytes.Equal(got, want) {
						t.Fatalf("SOCKS5 reply %x: %v", got, err)
					}
				}
				talk([]byte{5, 1, 0}, []byte{5, 0})
				var request []byte
				switch mode {
				case "socks5-ipv4":
					request = []byte{5, 1, 0, 1, 1, 1, 1, 1}
				case "socks5-ipv6":
					request = append([]byte{5, 1, 0, 4}, net.ParseIP("2606:4700:4700::1111").To16()...)
				default:
					request = append([]byte{5, 1, 0, 3, 11}, "example.com"...)
				}
				talk(append(request, 1, 187), []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			case "http-connect":
				if _, err := io.WriteString(raw, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				response, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"})
				if err != nil || response.StatusCode != 200 {
					t.Fatalf("CONNECT response %v: %v", response, err)
				}
			}
			cfg := origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			cfg.ServerName = "example.com"
			tlsConn := tls.Client(raw, cfg)
			if _, err := io.WriteString(tlsConn, "GET /through-proxy HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			_ = tlsConn.Close()
			if err != nil || response.StatusCode != 200 || string(data) != "origin over TLS" {
				t.Fatalf("TLS response %d %q: %v", response.StatusCode, data, err)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("adapter did not release connection")
			}
		})
	}
}

func TestProxyDenials(t *testing.T) {
	h, err := newRelay(testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.tcp = newTCPRelay(tcpLifetime, func(context.Context, string, string) (net.Conn, error) {
		t.Error("denied destination reached dial")
		return nil, io.EOF
	})
	actor := httptest.NewTLSServer(h)
	defer actor.Close()
	c, err := newRelayClient(actor.URL, testToken, "")
	if err != nil {
		t.Fatal(err)
	}
	c.dialer.TLSClientConfig = actor.Client().Transport.(*http.Transport).TLSClientConfig
	for _, tc := range []struct{ name, mode, input, want string }{
		{"wrong method", "http-connect", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 405"},
		{"block metadata via CONNECT", "http-connect", "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n", "HTTP/1.1 403"},
		{"bad authentication offer", "socks5", "\x05\x01\x02", "\x05\xff"},
		{"block IPv4 loopback via SOCKS5", "socks5", "\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x01\xbb", "\x05\x00\x05\x02"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				if conn, err := listener.AcceptTCP(); err == nil {
					c.handleLocal(conn, tc.mode, "")
				}
			}()
			raw, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(time.Second))
			if _, err := io.WriteString(raw, tc.input); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, len(tc.want))
			if _, err := io.ReadFull(raw, data); err != nil || string(data) != tc.want {
				t.Fatalf("reply %q: %v", data, err)
			}
		})
	}
}

func TestDoctorDistinguishesActorErrors(t *testing.T) {
	h, err := newRelay(testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.tcp = newTCPRelay(tcpLifetime, func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case "example.com:443":
			return nil, errTCPDNS
		case "example.com:444":
			return nil, errTCPAddress
		default:
			return nil, io.EOF
		}
	})
	actor := httptest.NewTLSServer(h)
	defer actor.Close()
	for _, tc := range []struct{ key, target, want string }{
		{"incorrect", "example.com:443", "relay key"},
		{testToken, "example.com:443", "DNS"},
		{testToken, "example.com:444", "non-public"},
		{testToken, "example.com:445", "upstream TCP"},
	} {
		c, err := newRelayClient(actor.URL, tc.key, "")
		if err != nil {
			t.Fatal(err)
		}
		c.dialer.TLSClientConfig = actor.Client().Transport.(*http.Transport).TLSClientConfig
		var log bytes.Buffer
		if err := c.doctor(&log, actor.Client(), tc.target, time.Second); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(log.String(), "readiness: OK") || strings.Contains(log.String()+err.Error(), tc.key) {
			t.Fatalf("doctor %s: %v, %q", tc.want, err, log.String())
		}
	}
}

func TestDoctorSoakAndLifetime(t *testing.T) {
	h, err := newRelay(testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.tcp = newTCPRelay(15*time.Minute, func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); _, _ = io.Copy(io.Discard, b) }()
		return a, nil
	})
	actor := httptest.NewTLSServer(h)
	defer actor.Close()
	c, err := newRelayClient(actor.URL, testToken, "")
	if err != nil {
		t.Fatal(err)
	}
	c.dialer.TLSClientConfig = actor.Client().Transport.(*http.Transport).TLSClientConfig
	var out bytes.Buffer
	if err := c.doctor(&out, actor.Client(), "example.com:443", 30*time.Millisecond); err != nil ||
		!strings.Contains(out.String(), "configured lifetime 15m0s") || !strings.Contains(out.String(), "TCP soak: OK") {
		t.Fatalf("doctor soak: %v, %q", err, out.String())
	}
	if err := c.doctor(io.Discard, actor.Client(), "example.com:443", 15*time.Minute); err == nil || !strings.Contains(err.Error(), "before the negotiated") {
		t.Fatalf("invalid soak: %v", err)
	}
	for _, input := range []string{"9", "1801", "10m", "-1", "18446744073709551616"} {
		if _, err := parseTCPLifetime(input); err == nil {
			t.Fatalf("invalid lifetime %q accepted", input)
		}
	}
	if got := negotiatedLifetime(http.Header{}); got != 2*time.Minute {
		t.Fatalf("older server lifetime: %s", got)
	}
}

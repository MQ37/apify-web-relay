package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

const testToken = "fake-test-token-not-a-real-secret-0000"

func relayRequest(t *testing.T, dest, method, body string, headers http.Header) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/relay", strings.NewReader(body))
	r.Header.Set("X-Relay-Key", testToken)
	r.Header.Set("X-Relay-Target", dest)
	r.Header.Set("X-Relay-Method", method)
	if headers != nil {
		raw, err := json.Marshal(headers)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-Relay-Headers", base64.RawURLEncoding.EncodeToString(raw))
	}
	return r
}

func TestRelayHTTP(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "PATCH" || r.URL.RequestURI() != "/resource%2Fname?x=1&x=2" || string(body) != "\x00\xffpayload" {
			t.Errorf("unexpected request: %s %s %q", r.Method, r.URL.RequestURI(), body)
		}
		if r.Header.Get("Authorization") != "Bearer upstream-test" || r.Header.Get("Cookie") != "session=test" || r.Header.Get("X-Relay-Key") != "" || r.Header.Get("X-Apify-Authorization") != "" || r.Header.Get("X-Injected") != "" {
			t.Errorf("wrong upstream headers: %v", r.Header)
		}
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.Header().Set("Location", "https://other.example/next")
		w.Header().Set("Connection", "X-Internal")
		w.Header().Set("X-Internal", "hop")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, "\x00\xffresponse")
	}))
	defer origin.Close()
	transport := origin.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	}
	transport.TLSClientConfig.ServerName = "example.com"
	// httptest's bundled certificate is issued for example.com.
	h, err := newRelay(testToken, transport)
	if err != nil {
		t.Fatal(err)
	}
	r := relayRequest(t, "https://example.com/resource%2Fname?x=1&x=2", "PATCH", "\x00\xffpayload", http.Header{
		"Authorization": {"Bearer upstream-test"}, "Cookie": {"session=test"},
		"Connection": {"X-Injected"}, "X-Injected": {"hop"},
	})
	r.Header.Set("X-Apify-Authorization", "Bearer ingress-test")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get("X-Relay-Status") != "307" || w.Body.String() != "\x00\xffresponse" || w.Header().Get("Location") != "" {
		t.Fatalf("unexpected relay response: %d %v %q", w.Code, w.Header(), w.Body.String())
	}
	raw, err := base64.RawURLEncoding.DecodeString(w.Header().Get("X-Relay-Headers"))
	if err != nil {
		t.Fatal(err)
	}
	var headers http.Header
	if err = json.Unmarshal(raw, &headers); err != nil {
		t.Fatal(err)
	}
	if strings.Join(headers.Values("Set-Cookie"), ",") != "a=1,b=2" || headers.Get("Location") != "https://other.example/next" || headers.Get("X-Internal") != "" {
		t.Fatalf("unexpected upstream metadata: %v", headers)
	}
}

func TestRejectsOutsideContract(t *testing.T) {
	h, err := newRelay(testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, url, method, key string
		length                 int64
		want                   int
	}{
		{"auth", "https://example.com", "GET", "wrong", 0, 401},
		{"unqualified name", "https://localhost", "GET", testToken, 0, 400},
		{"literal", "http://127.0.0.1", "GET", testToken, 0, 403},
		{"metadata", "http://169.254.169.254", "GET", testToken, 0, 403},
		{"mapped private", "https://[::ffff:10.0.0.1]", "GET", testToken, 0, 403},
		{"bad port", "https://example.com:65536", "GET", testToken, 0, 400},
		{"scheme", "file:///etc/hosts", "GET", testToken, 0, 400},
		{"userinfo", "https://user@example.com", "GET", testToken, 0, 400},
		{"connect", "https://example.com", "CONNECT", testToken, 0, 405},
		{"large", "https://example.com", "POST", testToken, 8<<20 + 1, 413},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := relayRequest(t, tt.url, tt.method, "", nil)
			r.Header.Set("X-Relay-Key", tt.key)
			r.ContentLength = tt.length
			h.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("status %d, want %d: %s", w.Code, tt.want, w.Body)
			}
		})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != 204 {
		t.Fatalf("readiness: %d", w.Code)
	}
}

func TestDialChecksEveryAnswerAndPinsAddress(t *testing.T) {
	for _, nonpublic := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "100.64.0.1", "192.0.2.1", "::ffff:127.0.0.1", "fd00::1", "64:ff9b::a00:1", "2002:7f00:1::"} {
		resolution := func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr(nonpublic)}, nil
		}
		_, err := publicDial(resolution, func(context.Context, string, string) (net.Conn, error) {
			t.Fatalf("mixed DNS answer containing %s reached dial", nonpublic)
			return nil, nil
		})(context.Background(), "tcp", "example.com:443")
		if err == nil {
			t.Fatalf("mixed answer %s was allowed", nonpublic)
		}
	}
	resolution := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "example.com." {
			t.Fatalf("unexpected DNS look up: %s %s", network, host)
		}
		return []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111")}, nil
	}
	called := false
	_, err := publicDial(resolution, func(_ context.Context, network, address string) (net.Conn, error) {
		called = true
		if network != "tcp" || address != "[2606:4700:4700::1111]:443" {
			t.Fatalf("address was not pinned: %s %s", network, address)
		}
		return nil, io.EOF
	})(context.Background(), "tcp", "example.com:443")
	if !called || err == nil {
		t.Fatal("expected pinned dial and propagated failure")
	}
}

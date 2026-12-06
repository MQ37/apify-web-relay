package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestTCPWebSocketRoundTrip(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	greeting, request, reply := []byte{0, 255, 1}, bytes.Repeat([]byte{0, 127, 255}, 20000), []byte{254, 0, 3}
	origin := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			origin <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = conn.Write(greeting); err != nil {
			origin <- err
			return
		}
		data := make([]byte, len(request))
		if _, err = io.ReadFull(conn, data); err != nil {
			origin <- err
			return
		}
		if !bytes.Equal(data, request) {
			origin <- io.ErrUnexpectedEOF
			return
		}
		if n, err := conn.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			origin <- io.ErrUnexpectedEOF
			return
		}
		_, err = conn.Write(reply)
		origin <- err
	}()
	h, err := newRelay(testToken, "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.enableTCP("example.com:2222", func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != "example.com:2222" {
			t.Errorf("unexpected dial: %s %s", network, addr)
			return nil, io.ErrUnexpectedEOF
		}
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(h)
	defer server.Close()
	dialer := websocket.Dialer{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig, HandshakeTimeout: 2 * time.Second}
	endpoint := "wss" + strings.TrimPrefix(server.URL, "https") + "/v1/tcp"
	conn, _, err := dialer.Dial(endpoint, http.Header{"X-Relay-Key": {testToken}, "X-Relay-Target": {"example.com:2222"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for _, want := range [][]byte{greeting, reply} {
		var data []byte
		for len(data) < len(want) {
			kind, part, err := conn.ReadMessage()
			if kind != websocket.BinaryMessage || err != nil {
				t.Fatalf("binary stream: %d %v", kind, err)
			}
			data = append(data, part...)
		}
		if !bytes.Equal(data, want) {
			t.Fatalf("unexpected bytes: %x", data)
		}
		if bytes.Equal(want, greeting) {
			for _, piece := range [][]byte{request[:1024], request[1024:]} {
				if err := conn.WriteMessage(websocket.BinaryMessage, piece); err != nil {
					t.Fatal(err)
				}
			}
			if err := conn.WriteMessage(websocket.BinaryMessage, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if kind, payload, err := conn.ReadMessage(); kind != websocket.BinaryMessage || len(payload) != 0 || err != nil {
		t.Fatalf("missing origin FIN: %d %x %v", kind, payload, err)
	}
	if _, _, err := conn.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("origin EOF did not close normally: %v", err)
	}
	if err := <-origin; err != nil {
		t.Fatal(err)
	}
}

func TestTCPEndpointPolicy(t *testing.T) {
	h, err := newRelay(testToken, "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	dial := func(context.Context, string, string) (net.Conn, error) {
		t.Error("denied request reached dialer")
		return nil, io.EOF
	}
	check := func(key, target, origin string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/tcp", nil)
		req.Header.Set("X-Relay-Key", key)
		req.Header.Set("X-Relay-Target", target)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("got %d, want %d: %s", w.Code, want, w.Body)
		}
	}
	check(testToken, "example.com:2222", "", 404)
	for _, value := range []string{"127.0.0.1:443", "*.example.com:443", "example.com:0", "example.com:65536", "example.com:00443"} {
		if err := h.enableTCP(value, dial); err == nil {
			t.Errorf("bad configuration accepted: %s", value)
		}
	}
	if err := h.enableTCP("example.com:2222", dial); err != nil {
		t.Fatal(err)
	}
	check("wrong", "example.com:2222", "", 401)
	check(testToken, "example.com:443", "", 403)
	check(testToken, "other.example:2222", "", 403)
	check(testToken, "example.com:2222", "https://example.com", 403)
	check(testToken, "example.com:2222", "", 426)
}

func TestTCPHardDeadlineReleasesIdleOrigin(t *testing.T) {
	h, err := newRelay(testToken, "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	if err := h.enableTCP("example.com:443", func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(io.Discard, b)
			close(closed)
		}()
		return a, nil
	}); err != nil {
		t.Fatal(err)
	}
	h.tcp.lifetime = 100 * time.Millisecond
	server := httptest.NewTLSServer(h)
	defer server.Close()
	c, err := newRelayClient(server.URL, testToken, "")
	if err != nil {
		t.Fatal(err)
	}
	c.dialer.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig
	ws, _, err := c.open(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("idle origin remained open past the tunnel deadline")
	}
}

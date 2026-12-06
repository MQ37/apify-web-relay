package main

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const (
	tcpParallel       = 2
	tcpLifetime       = 2 * time.Minute
	maxTCPLifetime    = 30 * time.Minute
	tcpLifetimeHeader = "X-Relay-TCP-Lifetime-Seconds"
	tcpMaxMessage     = 1 << 20
	tcpMaxBytes       = 64 << 20
)

type tcpRelay struct {
	targets  map[string]struct{}
	dial     func(context.Context, string, string) (net.Conn, error)
	slots    chan struct{}
	lifetime time.Duration
}

func validPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == port
}

func parseTCPLifetime(raw string) (time.Duration, error) {
	if raw == "" {
		return tcpLifetime, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 10 || n > int(maxTCPLifetime/time.Second) {
		return 0, errors.New("RELAY_TCP_LIFETIME_SECONDS must be an integer from 10 to 1800")
	}
	return time.Duration(n) * time.Second, nil
}

func negotiatedLifetime(h http.Header) time.Duration {
	duration, err := parseTCPLifetime(h.Get(tcpLifetimeHeader))
	if err != nil {
		return tcpLifetime
	}
	return duration
}

func tcpTarget(s string) string {
	host, port, err := net.SplitHostPort(strings.ToLower(s))
	if err != nil || !dnsName(host) || !validPort(port) {
		return ""
	}
	return net.JoinHostPort(host, port)
}

func (h *relay) enableTCP(config string, dial func(context.Context, string, string) (net.Conn, error)) error {
	if config == "" {
		return nil
	}
	targets := make(map[string]struct{})
	for entry := range strings.SplitSeq(config, ",") {
		target := tcpTarget(strings.TrimSpace(entry))
		if target == "" {
			return errors.New("RELAY_TCP_TARGETS must list exact DNS host:port pairs")
		}
		targets[target] = struct{}{}
	}
	if dial == nil {
		dial = newPublicDial()
	}
	h.tcp = &tcpRelay{targets: targets, dial: dial, slots: make(chan struct{}, tcpParallel), lifetime: tcpLifetime}
	return nil
}

var tcpUpgrader = websocket.Upgrader{
	HandshakeTimeout: 5 * time.Second,
	CheckOrigin:      func(r *http.Request) bool { return len(r.Header.Values("Origin")) == 0 },
}

func (h *tcpRelay) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	target := tcpTarget(r.Header.Get(targetHeader))
	if _, ok := h.targets[target]; !ok || len(r.Header.Values(targetHeader)) != 1 || len(r.Header.Values("Origin")) != 0 {
		w.Header().Set(relayErrorHeader, "allowlist")
		http.Error(w, "TCP destination or origin not allowed", http.StatusForbidden)
		return
	}
	key, keyErr := base64.StdEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	if !websocket.IsWebSocketUpgrade(r) || r.ProtoMajor != 1 ||
		r.Header.Get("Sec-WebSocket-Version") != "13" || keyErr != nil || len(key) != 16 {
		w.Header().Set("Upgrade", "websocket")
		http.Error(w, "WebSocket Upgrade required", http.StatusUpgradeRequired)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set(relayErrorHeader, "busy")
		http.Error(w, "TCP relay busy", http.StatusTooManyRequests)
		return
	}
	upstream, err := h.dial(r.Context(), "tcp", target)
	if err != nil {
		stage := "upstream"
		switch {
		case errors.Is(err, errTCPDNS):
			stage = "dns"
		case errors.Is(err, errTCPAddress):
			stage = "non-public"
		}
		w.Header().Set(relayErrorHeader, stage)
		http.Error(w, "TCP connection failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	ws, err := tcpUpgrader.Upgrade(w, r, http.Header{
		tcpLifetimeHeader: {strconv.Itoa(int(h.lifetime / time.Second))},
	})
	if err != nil {
		return
	}
	start := time.Now()
	sent, received, code := bridgeTCP(ws, upstream, h.lifetime, true)
	log.Printf("tcp_session to_client_bytes=%d to_origin_bytes=%d duration_ms=%d close_code=%d", sent, received, time.Since(start).Milliseconds(), code)
}

// Binary messages are bytes in order; an empty message signals TCP FIN.
// A full WebSocket close or a transport error terminates both directions.
func bridgeTCP(ws *websocket.Conn, socket net.Conn, lifetime time.Duration, heartbeat bool) (int, int, int) {
	deadline := time.Now().Add(lifetime)
	_ = socket.SetDeadline(deadline)
	_ = ws.SetReadDeadline(deadline)
	ws.SetReadLimit(tcpMaxMessage)
	if heartbeat {
		stop := make(chan struct{})
		defer close(stop)
		go keepWebSocketAlive(ws, stop)
	}
	type result struct {
		code int
		sent bool
		n    int
	}
	done := make(chan result, 2)
	go func() {
		n, code := tcpToWS(ws, socket, deadline)
		done <- result{code: code, sent: true, n: n}
	}()
	go func() {
		n, code := wsToTCP(socket, ws)
		done <- result{code: code, n: n}
	}()
	first := <-done
	var second result
	code := first.code
	both := first.code == websocket.CloseNormalClosure
	if both {
		second = <-done
		code = second.code
	}
	if code != 0 {
		_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(time.Second))
	}
	_ = ws.Close()
	_ = socket.Close()
	if !both {
		second = <-done
	}
	if first.sent {
		return first.n, second.n, code
	}
	return second.n, first.n, code
}

func keepWebSocketAlive(ws *websocket.Conn, stop <-chan struct{}) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(2*time.Second)) != nil {
				_ = ws.Close()
				return
			}
		}
	}
}

func tcpToWS(ws *websocket.Conn, socket net.Conn, deadline time.Time) (int, int) {
	var buf [16 << 10]byte
	remaining := tcpMaxBytes
	_ = ws.SetWriteDeadline(deadline)
	for {
		n, err := socket.Read(buf[:])
		if n > 0 {
			if n > remaining {
				return tcpMaxBytes - remaining, websocket.CloseMessageTooBig
			}
			if ws.WriteMessage(websocket.BinaryMessage, buf[:n]) != nil {
				return tcpMaxBytes - remaining, 0
			}
			remaining -= n
		}
		if err == io.EOF {
			if ws.WriteMessage(websocket.BinaryMessage, nil) != nil {
				return tcpMaxBytes - remaining, 0
			}
			return tcpMaxBytes - remaining, websocket.CloseNormalClosure
		}
		if err != nil {
			return tcpMaxBytes - remaining, websocket.CloseGoingAway
		}
	}
}

func wsToTCP(socket net.Conn, ws *websocket.Conn) (int, int) {
	remaining := tcpMaxBytes
	for {
		kind, data, err := ws.ReadMessage()
		if err != nil {
			return tcpMaxBytes - remaining, 0
		}
		if kind != websocket.BinaryMessage {
			return tcpMaxBytes - remaining, websocket.CloseUnsupportedData
		}
		if len(data) == 0 {
			if conn, ok := socket.(interface{ CloseWrite() error }); ok {
				err := conn.CloseWrite()
				if err == nil {
					return tcpMaxBytes - remaining, websocket.CloseNormalClosure
				}
				return tcpMaxBytes - remaining, websocket.CloseGoingAway
			}
			return tcpMaxBytes - remaining, websocket.CloseInternalServerErr
		}
		if len(data) > remaining {
			return tcpMaxBytes - remaining, websocket.CloseMessageTooBig
		}
		n, err := socket.Write(data)
		remaining -= n
		if err != nil {
			return tcpMaxBytes - remaining, websocket.CloseGoingAway
		}
	}
}

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
)

func (c *relayClient) doctor(out io.Writer, client *http.Client, target string, soak time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.httpOrigin+"/", nil)
	if err != nil {
		return errors.New("readiness: invalid Actor origin")
	}
	req.Header = c.headers.Clone()
	req.Header.Del(keyHeader)
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("readiness: Actor connection, TLS, or timeout failure")
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		fmt.Fprintln(out, "readiness: OK (HTTP 204)")
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("readiness: Apify authentication or Actor permission denied (HTTP %d)", resp.StatusCode)
	default:
		return fmt.Errorf("readiness: Actor endpoint not ready (HTTP %d)", resp.StatusCode)
	}
	ws, lifetime, err := c.open(ctx, target)
	if err != nil {
		return fmt.Errorf("TCP handshake: %w", err)
	}
	defer ws.Close()
	fmt.Fprintf(out, "TCP handshake: OK (upstream connected; configured lifetime %s)\n", lifetime)
	if soak == 0 {
		return nil
	}
	if soak+5*time.Second >= lifetime {
		return errors.New("soak must end at least five seconds before the negotiated tunnel lifetime")
	}
	start := time.Now()
	_ = ws.SetReadDeadline(start.Add(soak + 5*time.Second))
	ws.SetReadLimit(tcpMaxMessage)
	const probe = "relay-doctor"
	pong := errors.New("doctor pong")
	ws.SetPongHandler(func(payload string) error {
		if payload == probe {
			return pong
		}
		return nil
	})
	timer := time.AfterFunc(soak, func() {
		if err := ws.WriteControl(websocket.PingMessage, []byte(probe), start.Add(soak+5*time.Second)); err != nil {
			_ = ws.Close()
		}
	})
	defer timer.Stop()
	for {
		kind, reader, err := ws.NextReader()
		if errors.Is(err, pong) {
			fmt.Fprintf(out, "TCP soak: OK after %s (WebSocket answered ping)\n", soak)
			return nil
		}
		if err != nil {
			return errors.New("TCP soak: tunnel closed or did not answer the final ping")
		}
		n, err := io.Copy(io.Discard, reader)
		if err != nil {
			return errors.New("TCP soak: tunnel closed during data transfer")
		}
		if kind != websocket.BinaryMessage || n == 0 {
			return errors.New("TCP soak: upstream stream is no longer open")
		}
	}
}

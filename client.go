package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const handshakeTimeout = 125 * time.Second
const relayErrorHeader = "X-Relay-Error"

type relayClient struct {
	httpOrigin string
	wsURL      string
	headers    http.Header
	dialer     websocket.Dialer
}

func newRelayClient(actor, key, token string) (*relayClient, error) {
	u, err := url.Parse(actor)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("-url must be an HTTPS origin")
	}
	if key == "" {
		return nil, errors.New("RELAY_KEY is required")
	}
	headers := http.Header{keyHeader: {key}}
	if token != "" {
		host := strings.ToLower(u.Hostname())
		if !strings.HasSuffix(host, ".apify.actor") && !strings.HasSuffix(host, ".runs.apify.net") {
			return nil, errors.New("APIFY_TOKEN may only be sent to an Apify Actor hostname")
		}
		headers.Set("X-Apify-Authorization", "Bearer "+token)
	}
	origin := "https://" + u.Host
	return &relayClient{httpOrigin: origin, wsURL: "wss://" + u.Host + "/v1/tcp", headers: headers, dialer: websocket.Dialer{HandshakeTimeout: handshakeTimeout}}, nil
}

type handshakeError struct {
	status int
	stage  string
}

func (e *handshakeError) Error() string {
	if e.status == 0 {
		return e.stage
	}
	return fmt.Sprintf("%s (HTTP %d)", e.stage, e.status)
}

func (c *relayClient) open(ctx context.Context, target string) (*websocket.Conn, time.Duration, error) {
	headers := c.headers.Clone()
	headers.Set(targetHeader, target)
	ws, resp, err := c.dialer.DialContext(ctx, c.wsURL, headers)
	if err != nil {
		if resp == nil {
			return nil, 0, &handshakeError{stage: "WebSocket gateway connection, TLS, or timeout failure"}
		}
		_ = resp.Body.Close()
		stage := "gateway rejected WebSocket upgrade"
		switch resp.Header.Get(relayErrorHeader) {
		case "relay-key":
			stage = "invalid relay key"
		case "allowlist":
			stage = "destination not on TCP allowlist"
		case "dns":
			stage = "upstream DNS lookup failed"
		case "non-public":
			stage = "DNS resolved to a non-public address"
		case "upstream":
			stage = "upstream TCP connection failed"
		case "busy":
			stage = "relay is at its TCP concurrency limit"
		default:
			switch resp.StatusCode {
			case 401, 403:
				stage = "authentication or destination rejected by gateway or earlier relay build"
			case 404:
				stage = "TCP endpoint unavailable or disabled"
			case 429:
				stage = "gateway rate limit or relay busy"
			}
		}
		return nil, 0, &handshakeError{status: resp.StatusCode, stage: stage}
	}
	return ws, negotiatedLifetime(resp.Header), nil
}

func runRelayClient(mode string, args []string) error {
	options := flag.NewFlagSet(mode, flag.ContinueOnError)
	actor := options.String("url", "", "HTTPS Actor origin")
	var listen, destination *string
	var soak *time.Duration
	switch mode {
	case "doctor":
		destination = options.String("target", "", "approved DNS host:port")
		soak = options.Duration("soak", 0, "verify the tunnel stays open for this duration")
	case "connect":
		destination = options.String("target", "", "approved DNS host:port")
		listen = options.String("listen", "127.0.0.1:9443", "loopback TCP listener")
	case "socks5":
		listen = options.String("listen", "127.0.0.1:1080", "loopback SOCKS5 listener")
	case "http-connect":
		listen = options.String("listen", "127.0.0.1:8081", "loopback HTTP CONNECT listener")
	default:
		return errors.New("expected connect, socks5, http-connect, or doctor")
	}
	if err := options.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if options.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	target := ""
	if destination != nil {
		target = tcpTarget(*destination)
		if target == "" {
			return errors.New("-target must be a DNS host:port")
		}
	}
	c, err := newRelayClient(*actor, os.Getenv("RELAY_KEY"), os.Getenv("APIFY_TOKEN"))
	if err != nil {
		return err
	}
	if mode == "doctor" {
		if *soak < 0 || *soak >= maxTCPLifetime {
			return errors.New("-soak must be nonnegative and below 30m")
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		client := &http.Client{Transport: transport, Timeout: handshakeTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		defer transport.CloseIdleConnections()
		return c.doctor(os.Stdout, client, target, *soak)
	}
	address, err := netip.ParseAddrPort(*listen)
	if err != nil || !address.Addr().IsLoopback() || address.Port() == 0 {
		return errors.New("-listen must be a loopback IP and port")
	}
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(address))
	if err != nil {
		return err
	}
	defer listener.Close()
	log.Printf("mode=%s listening=%s", mode, listener.Addr())
	slots := make(chan struct{}, tcpParallel)
	for {
		socket, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); c.handleLocal(socket, mode, target) }()
		default:
			_ = socket.Close()
			log.Print("local TCP relay busy")
		}
	}
}

func (c *relayClient) handleLocal(socket *net.TCPConn, mode, target string) {
	defer socket.Close()
	var stream net.Conn = socket
	reply := func(int) error { return nil }
	_ = socket.SetDeadline(time.Now().Add(5 * time.Second))
	var err error
	switch mode {
	case "socks5":
		target, err = readSOCKS(socket)
		reply = func(status int) error { return writeSOCKSResult(socket, status) }
	case "http-connect":
		stream, target, err = readCONNECT(socket)
		reply = func(status int) error { return writeCONNECTResult(socket, status) }
	}
	if err != nil {
		return
	}
	_ = socket.SetDeadline(time.Time{})
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	ws, lifetime, err := c.open(ctx, target)
	cancel()
	_ = socket.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		var failure *handshakeError
		status := http.StatusBadGateway
		if errors.As(err, &failure) && failure.status != 0 {
			status = failure.status
		}
		_ = reply(status)
		log.Print(err)
		return
	}
	defer ws.Close()
	if reply(http.StatusOK) != nil {
		return
	}
	bridgeTCP(ws, stream, lifetime, false)
}

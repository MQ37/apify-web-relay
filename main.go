package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	maxUpload      = 8 << 20
	maxDownload    = 64 << 20
	maxMetadata    = 8 << 10
	maxParallel    = 8
	keyHeader      = "X-Relay-Key"
	targetHeader   = "X-Relay-Target"
	methodHeader   = "X-Relay-Method"
	metadataHeader = "X-Relay-Headers"
	statusHeader   = "X-Relay-Status"
)

type relay struct {
	key      [sha256.Size]byte
	upstream http.RoundTripper
	slots    chan struct{}
	tcp      *tcpRelay
}

func newRelay(token string, upstream http.RoundTripper) (*relay, error) {
	if len(token) < 32 || len(token) > 256 || strings.IndexFunc(token, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_')
	}) >= 0 {
		return nil, errors.New("RELAY_KEY must use 32–256 base64url characters")
	}
	if upstream == nil {
		upstream = outboundTransport()
	}
	return &relay{key: sha256.Sum256([]byte(token)), upstream: upstream, slots: make(chan struct{}, maxParallel)}, nil
}

func (h *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == "/v1/tcp" && h.tcp != nil {
		if h.authorize(w, r) {
			h.tcp.serve(w, r)
		}
		return
	}
	if r.URL.Path != "/v1/relay" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !h.authorize(w, r) {
		return
	}
	if len(r.Header.Values(targetHeader)) != 1 || len(r.Header.Values(methodHeader)) > 1 || len(r.Header.Values(metadataHeader)) > 1 {
		http.Error(w, "invalid relay control headers", http.StatusBadRequest)
		return
	}
	method := r.Header.Get(methodHeader)
	if method == "" {
		method = http.MethodGet
	}
	if strings.EqualFold(method, http.MethodConnect) || strings.EqualFold(method, http.MethodTrace) {
		http.Error(w, "upstream method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !httpToken(method) {
		http.Error(w, "invalid upstream method", http.StatusBadRequest)
		return
	}
	target, err := url.Parse(r.Header.Get(targetHeader))
	if err != nil || target.Host == "" || target.User != nil || target.Opaque != "" || target.Fragment != "" || (target.Scheme != "http" && target.Scheme != "https") {
		http.Error(w, "expected an absolute HTTP(S) URL without credentials or fragment", http.StatusBadRequest)
		return
	}
	host, port := normalizeHost(target.Hostname()), target.Port()
	if host == "" || (port != "" && !validPort(port)) || strings.HasSuffix(target.Host, ":") {
		http.Error(w, "invalid upstream host or port", http.StatusBadRequest)
		return
	}
	if nonPublicLiteral(host) {
		http.Error(w, "non-public destination blocked", http.StatusForbidden)
		return
	}
	target.Host = host
	if port != "" {
		target.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		target.Host = "[" + host + "]"
	}
	headers, err := requestHeaders(r.Header.Get(metadataHeader))
	if err != nil {
		http.Error(w, "invalid upstream header metadata", http.StatusBadRequest)
		return
	}
	if r.ContentLength > maxUpload {
		http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "relay busy", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	// Validate the full upload before calling an origin, including for chunked bodies.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUpload))
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "could not read upload", http.StatusBadRequest)
		}
		return
	}
	out, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}
	out.Header = headers
	resp, err := h.upstream.RoundTrip(out)
	if err != nil {
		if errors.Is(err, errTCPAddress) {
			http.Error(w, "non-public destination blocked", http.StatusForbidden)
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			http.Error(w, "upstream timed out", http.StatusGatewayTimeout)
		} else {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		}
		return
	}
	defer resp.Body.Close()
	writeResponse(w, method, resp)
}

func (h *relay) authorize(w http.ResponseWriter, r *http.Request) bool {
	values := r.Header.Values(keyHeader)
	if len(values) == 1 {
		key := sha256.Sum256([]byte(values[0]))
		if subtle.ConstantTimeCompare(key[:], h.key[:]) == 1 {
			return true
		}
	}
	w.Header().Set(relayErrorHeader, "relay-key")
	http.Error(w, "invalid relay key", http.StatusUnauthorized)
	return false
}

func writeResponse(w http.ResponseWriter, method string, resp *http.Response) {
	if resp.StatusCode < 200 {
		http.Error(w, "upstream protocol upgrade is unsupported", http.StatusBadGateway)
		return
	}
	noBody := method == http.MethodHead || resp.StatusCode == 204 || resp.StatusCode == 304
	stripHopHeaders(resp.Header)
	raw, err := json.Marshal(resp.Header)
	if err != nil || base64.RawURLEncoding.EncodedLen(len(raw)) > maxMetadata || (!noBody && resp.ContentLength > maxDownload) {
		http.Error(w, "upstream response exceeds relay limits", http.StatusBadGateway)
		return
	}
	w.Header().Set(statusHeader, strconv.Itoa(resp.StatusCode))
	w.Header().Set(metadataHeader, base64.RawURLEncoding.EncodeToString(raw))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if noBody {
		return
	}
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(http.StatusOK)
	written, err := io.CopyN(w, resp.Body, maxDownload)
	if err != nil && err != io.EOF {
		panic(http.ErrAbortHandler)
	}
	if written == maxDownload && resp.ContentLength == -1 {
		// Check for end-of-stream without sending a byte past the cap.
		if _, err := io.CopyN(io.Discard, resp.Body, 1); err != io.EOF {
			panic(http.ErrAbortHandler)
		}
	}
}

func requestHeaders(encoded string) (http.Header, error) {
	h := make(http.Header)
	if encoded == "" {
		return h, nil
	}
	invalid := errors.New("invalid headers")
	if len(encoded) > maxMetadata {
		return nil, invalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	var input http.Header
	if err != nil || json.Unmarshal(raw, &input) != nil || input == nil {
		return nil, invalid
	}
	for name, values := range input {
		if !httpToken(name) || len(values) == 0 {
			return nil, invalid
		}
		name = http.CanonicalHeaderKey(name)
		if _, duplicate := h[name]; duplicate {
			return nil, invalid
		}
		for _, value := range values {
			for i := range len(value) {
				if value[i] < ' ' && value[i] != '\t' || value[i] == 127 {
					return nil, invalid
				}
			}
		}
		h[name] = values
	}
	stripHopHeaders(h)
	for name := range h {
		if name == "Host" || name == "Content-Length" || name == "Expect" || name == "Forwarded" || strings.HasPrefix(name, "X-Forwarded-") || strings.HasPrefix(name, "X-Apify-") || strings.HasPrefix(name, "X-Relay-") {
			delete(h, name)
		}
	}
	return h, nil
}

func stripHopHeaders(h http.Header) {
	for _, value := range h.Values("Connection") {
		for name := range strings.SplitSeq(value, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(name)
	}
}

func httpToken(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c)) {
			return false
		}
	}
	return s != ""
}

func main() {
	if len(os.Args) > 1 {
		if err := runRelayClient(os.Args[1], os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	for _, name := range []string{"RELAY_ALLOWED_HOSTS", "RELAY_TCP_TARGETS"} {
		if _, present := os.LookupEnv(name); present {
			log.Fatal("remove ", name, ": this version serves the public internet without destination lists")
		}
	}
	h, err := newRelay(os.Getenv("RELAY_KEY"), nil)
	if err != nil {
		log.Fatal(err)
	}
	lifetime, err := parseTCPLifetime(os.Getenv("RELAY_TCP_LIFETIME_SECONDS"))
	if err != nil {
		log.Fatal(err)
	}
	switch os.Getenv("RELAY_TCP_ENABLED") {
	case "true":
		h.tcp = newTCPRelay(lifetime, nil)
	case "", "false":
	default:
		log.Fatal("RELAY_TCP_ENABLED must be true or false")
	}
	port := os.Getenv("ACTOR_WEB_SERVER_PORT")
	if port == "" {
		port = "8080"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		log.Fatal("invalid ACTOR_WEB_SERVER_PORT")
	}
	s := &http.Server{
		Addr: ":" + port, Handler: h, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 65 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	log.Print("web relay listening")
	log.Fatal(s.ListenAndServe())
}

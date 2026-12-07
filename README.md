<p align="center"><img src="logo.svg" width="132" alt="Red Passage medallion: an ivory signal crossing a red cross"></p>

# Private Web Relay

**Use curl, Git, or netcat to reach the public internet through Apify.**

The client listens on your machine. Your tools connect to it, and an authenticated [Apify Server Actor](https://docs.apify.com/actors/development/programming-interface/server-actors.md) opens the connection to the destination. There's no per-site setup. Scripts can also call the Actor’s HTTP API without running the client.

| If you have… | Use… |
| --- | --- |
| curl, Git, or an app that supports SOCKS | Local **SOCKS5** with `socks5h://` so the Actor resolves the destination |
| A tool configured with `HTTPS_PROXY` | Local **HTTP CONNECT**; origin TLS stays end to end |
| netcat or any raw TCP client | A fixed **loopback port** mapped to one remote destination |
| An HTTP-capable agent with no proxy setting | The Actor’s **HTTP relay API** |

## Install

With Go 1.25 or newer:

```sh
go install github.com/MQ37/apify-web-relay@latest
```

Run `apify-web-relay` from your Go bin directory (`$GOBIN`, or `$(go env GOPATH)/bin` by default). For a local checkout, use `go install .`.

## Configure it privately

1. Create a **private, single-tenant** Actor from this source, build it, and enable its **Server** interface in **Settings → Server**. The Actor definition enables the interface when pushed with the Apify CLI. Copy the HTTPS URL from the **Server** tab.[1][2]
2. Set these **runtime** variables in the Actor version. Do not inject secrets into the build or put them in `.actor/actor.json`.

   | Variable | Value |
   | --- | --- |
   | `RELAY_KEY` | Required; secret. Generate 32 random bytes, encoded as hex or unpadded base64url. |
   | `RELAY_TCP_ENABLED` | Optional; set `true` to enable TCP, SOCKS5, and HTTP CONNECT. HTTP forwarding works without it. |
   | `RELAY_TCP_LIFETIME_SECONDS` | Optional; integer `10–1800`. Defaults to `120`. The hosted gateway or origin may close the connection sooner. |

3. Use a scoped Apify token with permission to call the Actor. On the client, inject `APIFY_TOKEN` and `RELAY_KEY` through your secret manager. Set `ACTOR_URL` to the Server origin without a trailing slash. The Apify token is sent in `X-Apify-Authorization`; the separate `X-Relay-Key` is checked by the Actor.[2] Never put either credential in a URL.

Upgrading from an earlier build? Remove `RELAY_ALLOWED_HOSTS` and `RELAY_TCP_TARGETS` before switching builds; the new build refuses to start while either remains configured, rather than silently widening an existing deployment. If TCP was enabled and you want to keep it enabled, set `RELAY_TCP_ENABLED=true`.

## Quick start

The TCP examples assume `RELAY_TCP_ENABLED=true`.

**SOCKS5** (`CONNECT` to DNS names or public IP addresses; no `BIND` or `UDP ASSOCIATE`):

```sh
apify-web-relay socks5 -url "$ACTOR_URL" -listen 127.0.0.1:1080
```

In another shell:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

Use `socks5h` to resolve DNS on the Actor. With `socks5`, curl resolves locally and sends the IP instead.

**HTTP CONNECT** (authority-form only; not a plaintext HTTP forward proxy):

```sh
apify-web-relay http-connect -url "$ACTOR_URL" -listen 127.0.0.1:8081
```

In another shell:

```sh
HTTPS_PROXY=http://127.0.0.1:8081 curl https://example.com/
```

### TCP with netcat or other socket clients

For unmodified TCP programs, use a fixed local port.

```sh
apify-web-relay connect -url "$ACTOR_URL" -target example.com:80 -listen 127.0.0.1:9080
```

In another shell:

```sh
{ printf 'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'; sleep 2; } |
  nc -w 10 127.0.0.1 9080
```

The `sleep` keeps stdin open briefly for netcat variants that exit on EOF. Loopback listeners do not authenticate local processes; don’t expose them to untrusted users sharing the machine or its network namespace.

## HTTP interface

```sh
printf 'X-Apify-Authorization: Bearer %s\nX-Relay-Key: %s\n' "$APIFY_TOKEN" "$RELAY_KEY" |
  curl -fsSi --header @- --request POST \
    --header 'X-Relay-Target: https://example.com/' "$ACTOR_URL/v1/relay"
```

| Field | Contract |
| --- | --- |
| `POST /v1/relay` | Outer request is always POST. Its raw body becomes the upstream request body. |
| `X-Relay-Target` | Absolute HTTP(S) URL with a public DNS name or IP. Defaults to port 80 or 443 respectively; explicit ports are supported. No userinfo or fragment. |
| `X-Relay-Method` | Defaults to `GET`. Supports valid upstream method tokens except `CONNECT` and `TRACE`. |
| Request `X-Relay-Headers` | Optional unpadded base64url of a UTF-8 JSON object mapping names to arrays of values. Relay, Apify, framing, forwarding and hop-by-hop fields are stripped. |
| Outer `200` with `X-Relay-Status` | Upstream returned a response. Use this header for the upstream status; redirects are not followed. |
| Response `X-Relay-Headers` | End-to-end upstream headers in the same encoding, including repeated values. The body is binary; upstream `Content-Encoding` still applies. |
| Outer non-`200` | Relay or platform failure. Do not blindly retry mutations. |
| `GET /` | `204` readiness; does not make an outbound request. |

HTTP limits per run: eight concurrent requests, 8 MiB uploads, 64 MiB downloads, 8 KiB per encoded metadata header and a 60-second relay context. An oversized upload is rejected before contacting the target. An oversized or broken download detected after headers ends with an incomplete transfer. Use HTTPS for upstream credentials.

## Diagnose and measure

```sh
apify-web-relay doctor -url "$ACTOR_URL" -target example.com:443
```

Doctor checks Actor readiness, the authenticated WebSocket upgrade and the upstream TCP connection without sending application data. On this Actor version it distinguishes relay auth, DNS failure, non-public resolution, upstream dial failure, and capacity. Errors from the platform or older builds can be less specific.

For longer sessions, first use a private deployment and a test service you control that stays connected without application traffic. Set the Actor lifetime above the probe duration (e.g. `RELAY_TCP_LIFETIME_SECONDS=600` for a 5-minute probe):

```sh
apify-web-relay doctor -url "$ACTOR_URL" -target "$TEST_TARGET" -soak 5m
```

The probe requires a WebSocket pong after the full duration. It measures the connection with keepalives, not the gateway’s raw idle timeout or the target application’s health. The Actor sends a WebSocket ping every 20 seconds; pings never extend the configured lifetime. There is no automatic replay or reconnection of a dropped TCP stream. Stock `0.2` clients keep their original two-minute limit; new clients use a two-minute fallback if the server does not advertise a valid lifetime.

## Security and operations

- Anyone with access to the Actor and its relay key can reach public destinations. The Actor checks literal IPs and every DNS answer before dialing a validated address. Loopback, private, link-local (including cloud metadata), and special-use ranges remain blocked. Apify's own outbound restrictions still apply.
- TCP allows two tunnels per Actor run and at most 64 MiB in **each** direction per tunnel. Parallel runs have separate limits. Configure Apify account usage limits if you need an overall spending cap.
- A completed tunnel emits byte counts, duration, and close code. Connection logs omit destinations, payloads, and credentials. See [SECURITY.md](SECURITY.md) for the trust boundary and report guidance.
- The TCP transport is an authenticated binary [WebSocket](https://www.rfc-editor.org/rfc/rfc6455) at `/v1/tcp`. Empty binary messages represent TCP FIN. No UDP, transparent browser proxy, or OS-wide VPN is provided. Apify documents HTTP ingress rather than arbitrary exposed ports.[1][3]

## Build and test

Rootless Podman is sufficient. The runtime has just a static Go binary and CA certificates; the compiler is only in the build stage.[4]

```sh
podman build -t private-web-relay .
podman run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,exec,size=500m -e GOCACHE=/tmp/cache -e GOMODCACHE=/tmp/mod \
  -v "$PWD:/src:ro" -w /src docker.io/library/golang:1.25.14 \
  sh -ec 'go test -race -timeout=20s ./...; go vet ./...'
```

Hosted verification covered the HTTP relay, SOCKS5 and HTTP CONNECT with origin TLS, netcat, doctor, and destination denial checks through the stable Server URL. With the test lifetime set to 190 seconds, a single TCP/TLS stream to a controlled origin survived 135 seconds between two response markers. This verifies one sustained connection with WebSocket keepalives, not the gateway’s maximum duration or raw idle timeout. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for redistribution notices.

## Sources

[1] [Develop Server Actors](https://docs.apify.com/actors/development/programming-interface/server-actors.md)  
[2] [Apify Server Actor authentication and limits](https://docs.apify.com/actors/running/server-actors.md)  
[3] [Actor container web server](https://docs.apify.com/actors/development/programming-interface/container-web-server.md)  
[4] [Custom Actor Dockerfiles](https://docs.apify.com/actors/development/actor-definition/dockerfile.md)

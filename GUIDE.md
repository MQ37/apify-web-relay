# Private Web Relay — quick start

Use this guide to access a private Apify relay with curl, netcat, or your own code. No live credentials are distributed with the project.

## Get access

Ask the operator for the Actor’s HTTPS Server URL and a relay key through a secure channel. Use your own Apify token scoped to the Actor, with permission to call it. If you’re deploying your own copy, follow [Configure it privately](README.md#configure-it-privately) and set `RELAY_TCP_TARGETS=example.com:80,example.com:443` to enable the examples below.

Set `ACTOR_URL` to the Server URL without a trailing slash. Inject `APIFY_TOKEN` and `RELAY_KEY` from your secret manager. Do not copy real values into the bundle, a shell command, or a chat message. `credentials.env.example` lists the variables you need.

## 1. Send an HTTP request

```sh
printf 'X-Apify-Authorization: Bearer %s\nX-Relay-Key: %s\n' "$APIFY_TOKEN" "$RELAY_KEY" |
  curl -fsSi --header @- --request POST \
    --header 'X-Relay-Target: https://example.com/' "$ACTOR_URL/v1/relay"
```

A successful relay call returns HTTP 200 on the outer connection. Check `X-Relay-Status` for the destination’s actual HTTP status. See the [HTTP interface](README.md#http-interface) to send other methods, headers, or binary request bodies.

## 2. Connect with netcat

Use a matching client binary, or build one with Go 1.25 or newer (`go build -trimpath -o relay .`; use `relay.exe` on Windows). The commands below assume the executable is named `relay`.

Start a local listener for one approved remote destination:

```sh
./relay connect -url "$ACTOR_URL" \
  -target example.com:80 -listen 127.0.0.1:9080
```

In another terminal:

```sh
{ printf 'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'; sleep 2; } |
  nc -w 10 127.0.0.1 9080
```

Expect `HTTP/1.1 200 OK` and an `Example Domain` page. If the Actor is cold, allow more time for it to start. Any local process that can connect to this listener can use the configured destination. Use a separate listener for each target; stop the adapter when you’re done.

## 3. Keep TLS end to end

Run a listener targeting TLS port 443:

```sh
./relay connect -url "$ACTOR_URL" \
  -target example.com:443 -listen 127.0.0.1:9443
```

Then use curl with the original hostname, so TLS checks the destination’s certificate:

```sh
curl --noproxy '*' --connect-to example.com:443:127.0.0.1:9443 https://example.com/
```

For applications that accept a standard proxy setting, see the [SOCKS5 and HTTP CONNECT examples](README.md#quick-start). They support multiple destinations through the same local listener while preserving the Actor’s allowlist.

## Limits and troubleshooting

- **401:** check the Apify token and relay key separately. Only send them to the operator’s Actor URL.
- **403:** ask the operator to allow the exact destination. HTTP uses `RELAY_ALLOWED_HOSTS`; TCP uses `RELAY_TCP_TARGETS`.
- **404 on `/v1/tcp`:** the Actor may have TCP disabled or be running an older build.
- **429:** retry after an existing tunnel finishes. An Actor run allows two TCP tunnels. Each has a configurable lifetime (two minutes by default) and a 64 MiB cap in each direction.
- Run `./relay doctor -url "$ACTOR_URL" -target example.com:443` to check readiness, authentication, and upstream dial. For a sustained hosted test, see [Diagnose and measure](README.md#diagnose-and-measure).
- Remote native netcat, UDP forwarding, and OS-level VPN routing are not supported.

If you received a bundle with `SHA256SUMS`, verify it after extracting with `sha256sum -c SHA256SUMS`.

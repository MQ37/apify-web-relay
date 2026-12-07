# Security

## Deploy privately

Keep the Actor private and single-tenant. Use a scoped Apify token and a separate `RELAY_KEY` set as an Actor runtime secret. An authenticated caller can reach public destinations without prior approval, so only share access with people and agents you trust. Do not share production keys in a source repository, archive, URL, shell argument, or build environment. A shared key is not a per-user identity or quota; use separate Actors if teams or customers need isolation. An Actor run's limits are not account-wide limits.

## Understand what the relay can see

- The HTTP API is an application relay. The Actor processes request and response headers and bodies. Use HTTPS for upstream credentials.
- The TCP relay transports a byte stream. Use the target protocol’s own TLS or other end-to-end encryption when appropriate. HTTP CONNECT and SOCKS5 do not terminate origin TLS.
- The client listens only on a loopback address, but does not authenticate local processes. Use a dedicated machine or network namespace for mutually untrusted clients. Never expose the loopback listener via another port mapping or tunnel.
- The relay validates IP literals and every answer from DNS before dialing a vetted IP. Private, link-local, and special-use destinations are blocked. These checks are not a replacement for platform network isolation.

Actor logs contain connection byte counts, durations and close codes, not request payloads or credentials. Platform logging and retention are separate. If a key or token is exposed, revoke it, replace it, and stop affected running instances if immediate revocation matters. Deploy new configuration to a private test Actor before changing a shared service. Revert to the previously verified build and safe lifetime if upgrade or soak checks fail.

## Report an issue

Use the repository's private vulnerability reporting channel when enabled, or contact the maintainer privately. Include affected versions and a concise description, but not live credentials, traffic dumps, or third-party data. Do not test against another operator’s hosted Actor without permission.

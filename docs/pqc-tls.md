# Post-quantum TLS policy

Every credo service offers the hybrid key exchange **X25519MLKEM768** on every TLS
connection it makes (client) and accepts (listener). The hybrid combines classical X25519
with ML-KEM-768, so traffic recorded today cannot be decrypted later by a quantum computer.

Set `pqcMode` in each service's config file (`shepherd`, `corgi`, `vigil`, `dashboard`;
the dashboard also reads `DASHBOARD_PQC_MODE`). It takes effect at startup.

| `pqcMode` | Offers | A peer without ML-KEM |
|---|---|---|
| `prefer` (default) | the hybrid group first, then classical groups | connects with a classical group; logged as a **warning** |
| `require` | **only** `X25519MLKEM768`, over TLS 1.3 only | the handshake fails |

## Peers outside our control

Let's Encrypt cannot do a post-quantum key exchange yet (it negotiates plain X25519), so a
`require` deployment would be unable to issue certificates. Mark such peers **exempt**: they
are still offered the hybrid group, but a classical fallback is expected and is logged at
INFO, and `require` does not apply to them.

* ACME CAs: `pqcExempt` in the CA's config. It defaults to `true` for every CA whose
  `provider` is not `vigil`, so Let's Encrypt is exempt and your own Vigil is not.
* `dyn.dns.he.net` (DNS-01 updates) is always exempt. It negotiates the hybrid group today.

The corgi endpoint monitor dials arbitrary hosts only to read their certificates; it is a
probe, not a credo connection, and is outside the policy.

## What you see in the logs

Each new connection logs its negotiated key exchange, once per peer and group, repeated
every 10 minutes if unchanged:

* `TLS key exchange is post-quantum direction=outbound peer=... group=X25519MLKEM768` (INFO)
* `PQC FALLBACK: negotiated a classical key exchange ... peer does not support X25519MLKEM768` (WARN)
* exempt peer, classical: INFO, not WARN.
* `require` refusals: `PQC REQUIRED: refused a client that cannot negotiate X25519MLKEM768`
  (ERROR, inbound) and a `PQC REQUIRED: the peer did not negotiate ...` suffix on outbound
  connection errors that the services log.

A TLS 1.2 connection logs no key exchange line (TLS 1.2 has no post-quantum group at all).

The dashboard (Node) logs its **outbound** connections only: Node implements
`getEphemeralKeyInfo()` for client sockets, so the key exchange of an accepted connection cannot
be observed there (a startup line says so). `require` still works on its listener, because it
restricts the handshake itself. A Node version that cannot name hybrid groups says so once per
peer; Node 26 names them for ordinary connections, but not when a client certificate is
presented, so the dashboard's mTLS connection to Shepherd logs "cannot confirm". The authoritative
record is the *peer's* inbound log line: Shepherd logs `direction=inbound peer=<dashboard host>` with the
negotiated group. Resumed sessions negotiate nothing new and log nothing.

## Rolling out `require`

1. Run every service on `prefer` and watch for `PQC FALLBACK` warnings. Each one names a peer
   that is not post-quantum yet.
2. Fix or exempt each one. Clients behind older builds, Node versions before 24, and
   TLS-1.2-only peers are the usual causes.
3. Switch services to `require` one at a time, listeners last: a `require` listener also
   refuses classical clients, so every client of it must already be post-quantum.
4. Reload by restart; `pqcMode` is read once at startup.

## Implementation

`credo-lib/src/pqc.rs` holds the policy for Rust: the mode, the rustls provider, and the
client config builder. Visibility uses rustls' `ClientSessionStore::set_kx_hint`, which
rustls calls on every full TLS 1.3 handshake with the peer name and the negotiated group, so
it works for any connector built from a config we supply (reqwest through
`use_preconfigured_tls`, hyper-rustls, tokio-rustls). New outbound clients should be built with
`credo_lib::pqc::client_config` so they are covered. The dashboard counterpart is
`dashboard/server/pqc.ts`.

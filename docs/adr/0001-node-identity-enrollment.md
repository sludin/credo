# 0001: Node identity is proven by the node, not vouched for by Shepherd

**Date:** 2026-12-20
**Status:** proposed

## Context

### Threat model

Shepherd is the control plane: it holds the assignments and the corgi
inventory, and it drives every issuance. We want a compromised Shepherd to be
able to *disrupt* the fleet (stop renewals, withhold assignments) but not to
*silently take it over*.

"Shepherd is compromised" is not one event. In rough order of likelihood:

1. **Read-only exposure** — a leaked backup, a disk snapshot, a file-read bug,
   a log line that says too much.
2. **Credential theft** — someone steals Shepherd's mTLS key or its vigil
   ACME account key and uses them from elsewhere.
3. **Full control** — someone runs code as Shepherd.

The design already handles (1) well. Private keys are generated on corgis
from a CSR that Shepherd requests (`POST /flock/{cert}/csr`), and Shepherd
stores only certs and chains (`persist_issued_material(..., None)` in
`shepherd/src/issuance.rs`). A read-only breach of Shepherd yields no keys.

There is a second property worth keeping. An attacker *without* keys must
get **new certs issued** to impersonate anything, and new issuance is
visible: it is recorded in vigil's issuance log and in public CT logs, and
the corgi monitor can report `cert-mismatch`. An attacker *with* stolen keys
can use the legitimately deployed certs without leaving any trail.

### The gap

For (2) and (3), Shepherd can currently mint any identity in the system:

- **Vigil's issuance policy is global, not per requester.**
  `IssuancePolicyConfig` holds `allowedDnsSuffixes` and
  `allowedIdentityUriPrefixes`; any authorised client may request any name
  that matches them.
- **Node identity URIs are not validated.** Vigil's ACME orders accept only
  `dns` identifiers. The `vigil://credo/node/...` URI travels inside the CSR
  and is checked only against the prefix list, and validation can use the
  internal `none-01` method, which passes automatically. Nothing proves the
  requester is the node named in the URI.
- **Enrollment is driven by Shepherd.** In bootstrap, the operator gives
  Shepherd the corgi's token and fingerprint. Shepherd fetches the CSR and
  signs it through vigil (`shepherd/src/routes_bootstrap.rs`).
- **Identity renewal is an ordinary assignment.** Shepherd requests a CSR and
  sends it to vigil like any other cert.
- **Shepherd holds the vigil `admin` role.** In the live config
  (`credo-config/hosts/home2/vigil.config.json`),
  `vigil://credo/service/shepherd` is mapped to `role: admin`.

So a compromised Shepherd can obtain a cert for any corgi identity, using a
key it controls. It can then impersonate that corgi to anything that trusts
vigil-issued identities.

### Why this matters now

We want two corgis to be able to serve the same certificate, with the same
private key, without per-node duplicate issuance (which runs into CA
duplicate-certificate rate limits). The proposed design is that the owning
corgi encrypts the private key to each replica's public encryption key, and
Shepherd relays the encrypted blob without being able to read it. Each
replica vouches for its encryption key by signing it with its **node identity
key**. That only protects anything if Shepherd cannot obtain a node identity
cert for itself. Sharing keys is therefore blocked on this ADR, and will be
covered by a follow-on ADR.

### Alternatives considered

- **Accept that a compromised Shepherd is game over, and let Shepherd generate
  and store all private keys.** That would make key sharing trivial and allow
  issuance while a corgi is offline. Rejected: it turns every read-only
  exposure (case 1) into a fleet-wide key leak. It makes use of stolen keys
  silent, and recovering from a breach would mean re-keying every cert
  rather than rotating Shepherd's own credentials. Protecting a central key
  store properly (HSM, KMS, TPM sealing) costs about as much as this design,
  and only covers the disk and backup cases.
- **Corgis talk to vigil directly.** This would allow real end-to-end mTLS,
  but every node would need network access to vigil, and vigil would be
  exposed to the whole fleet. Rejected: it breaks hub-and-spoke.
- **Shepherd as a TCP or TLS pass-through tunnel to vigil.** End-to-end mTLS
  without direct reachability, but it needs a new proxy listener and stream
  plumbing to solve a problem that signed requests solve more simply.
  Rejected.
- **Pure ACME, with a per-corgi ACME account bound to its identity through
  External Account Binding (EAB).** Workable and mostly standard. But each
  corgi would have to run the full ACME exchange (directory, nonces, order,
  finalize, download), and Shepherd would have to act as a general HTTP relay
  for vigil's ACME API without rewriting any URL, because ACME signs the
  target URL into each request. Rejected for transport cost, though the EAB
  idea of a one-time, operator-created binding is kept for enrollment below.

## Decision

Separate the two kinds of proof:

- **ACME** proves control of a *name*. It stays the protocol for service
  certs from every CA (vigil, Let's Encrypt, …).
- **Node identity** proves you *are a device*. It moves to a small,
  vigil-specific enrollment protocol shaped like EST (RFC 7030:
  `simpleenroll` / `simplereenroll`). Its requests are signed objects, so
  Shepherd can relay them unchanged but cannot forge them.

Corgis keep talking only to Shepherd; vigil keeps being reached only from
Shepherd. Authorisation comes from what a request proves, not from which
connection it arrived on.

### 1. Vigil authorises per requester and per identifier class

- Node identity URIs (`vigil://credo/node/*`) can be issued **only** through
  `/enroll` or `/reenroll` (below). The ACME path rejects them.
- Shepherd's role may request DNS names within the suffix policy, and nothing
  else. Specifically, Shepherd must not hold vigil `admin`, because the admin
  role can create enrollment approvals.
- Admin and service identities (`vigil://credo/service/*`, operator account
  identities) get the same treatment as node identities. Shepherd must not be
  able to mint its own or an operator's identity.
- `none-01` and the "URI inside the CSR" exception are removed from vigil's
  ACME path.

### 2. Enrollment: a first identity, approved by the operator on vigil

A new node has no previous key to prove anything with, so the operator
approves it, and the approval does not pass through Shepherd.

1. The corgi starts in bootstrap mode, generates its identity key, and prints
   the key's SPKI SHA-256 hash (the fingerprint of its public key).
2. The operator, authenticated to vigil with an admin client cert, creates a
   one-time approval:
   `vigil enroll approve --uri vigil://credo/node/corgi-02 --spki <hash> --ttl 1h`.
3. The operator tells Shepherd to enroll the corgi, as today. Shepherd
   fetches the CSR from the corgi's bootstrap port and forwards it to vigil's
   `POST /enroll`.
4. Vigil issues only if:
   - the CSR's public key matches an unused, unexpired approval,
   - the requested URI matches the approval's URI,
   - the CSR's self-signature verifies, which proves the requester holds the
     key.

   The approval is then consumed.

Shepherd sees the CSR and the resulting cert, both public. It never sees
anything that would let it enroll a different key.

### 3. Renewal: the node proves continuity with its current key

1. Shepherd decides a node identity needs renewal and asks the corgi for a
   renewal bundle. This is a data-free request, consistent with pull-based
   reconciliation.
2. The corgi generates a new key and CSR, and returns a bundle with:
   - the new CSR, self-signed by the new key,
   - its current identity cert,
   - a timestamp,
   - an outer signature over all of the above, made with its **current**
     identity key.
3. Shepherd forwards the bundle unchanged to vigil's `POST /reenroll`.
4. Vigil checks that:
   - the current cert was issued by vigil, has not expired and is not
     revoked,
   - the outer signature verifies with the current cert's key,
   - the CSR's URI equals the current cert's URI,
   - the CSR's self-signature verifies,
   - the timestamp is inside a short freshness window.
5. Vigil issues the new cert. Shepherd stores it, and the corgi pulls it
   through the normal cert-material path.

A replayed bundle can only yield a cert for the corgi's *own* new public key,
which is useless without the corgi's private key. The freshness window
mainly limits noise in the log.

### 4. Shepherd's role in identity certs

Shepherd still schedules identity renewals and still reports their state,
but it treats them as a distinct kind of issuance rather than an ordinary
`ManagedAssignment` through ACME. It cannot make the requests itself, only
relay them.

## Consequences

### What a compromised Shepherd can still do

- Stop or delay renewals of anything (denial of service).
- Withhold or reorder assignments, and run configured hooks on corgis.
  Operator-signed desired state, a possible later ADR, would close this.
- Request DNS certs within vigil's suffix policy, and public-CA certs for
  domains whose DNS credentials it holds. These requests are visible in
  vigil's issuance log and in CT logs.

### What it can no longer do

- Obtain a node, service or operator identity cert.
- Impersonate a corgi to anything that trusts vigil identities, including a
  future key-sharing owner checking a replica's encryption key.
- Approve enrollments.

### Operational changes

- **Enrollment gains one operator step on vigil**, the approval. Bootstrap
  tooling (`scripts/bootstrap`, the wizard) needs to run it, or prompt for
  it.
- **Identity cert lifetime matters more.** A corgi that stays offline past
  its identity cert's expiry cannot prove continuity and must be re-enrolled
  with a new approval. Identity certs should not use the `shortlived`
  profile, and should renew no later than halfway through their lifetime, so
  a node can be offline for a long time and still renew.
- **Revocation and decommissioning become vigil admin actions** (see the
  `retire-corgi` workflow). Shepherd may still be allowed to request
  revocation of a node identity; the worst it could do with that is knock the
  node offline.
- **Shepherd's vigil credential is downgraded** from `admin` to a role that
  can only request DNS certs. The operator needs their own vigil admin
  identity.

### Migration

Existing corgis already hold valid vigil-issued identity certs, so their
first `/reenroll` works without re-bootstrapping. Suggested order:

1. Add `/enroll`, `/reenroll` and approvals to vigil, while keeping the old
   paths.
2. Teach corgi to produce renewal bundles, and teach Shepherd to relay them.
   Switch identity renewals over to them.
3. Give the operator a vigil admin identity, then downgrade Shepherd's vigil
   role.
4. Reject node, service and operator URIs on the ACME path, and remove
   `none-01`.

### Invariants preserved

- mTLS remains on every inter-service path; nothing becomes optional.
- No new listeners, and no new network paths: corgi talks only to Shepherd,
  and vigil is reached only from Shepherd.
- Pull-based reconciliation is unchanged: Shepherd's request for a renewal
  bundle carries no config or cert payload.
- Private keys never leave the node that generated them.

### Open questions

- The format of the renewal bundle: a JWS over JSON (consistent with ACME
  tooling), or a CMS/PKCS#7 signed object (consistent with EST).
- Whether approvals can also be created through the dashboard. Only if the
  dashboard talks to vigil with the operator's own credential, never through
  Shepherd.
- Whether vigil's issuance log should become tamper-evident (a hash chain)
  and be audited from somewhere other than Shepherd.

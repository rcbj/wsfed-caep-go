<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# wsfed-caep

Server-side WS-Federation relying party for Go. It accepts SAML 2.0 bearer assertions, reads identity-provider federation metadata, writes relying-party metadata, verifies XML signatures, decrypts encrypted assertions, NameIDs and attributes (see [Encryption algorithms](docs/algorithms.md#encryption-algorithms)), and remembers assertion ids so a bearer token cannot be replayed. A Shared Signals poll receiver for CAEP and RISC is included. The relying party does not start that receiver.

License: MIT. Module `github.com/rcbj/wsfed-caep-go`, package `wsfed`. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `develop` and `main` are the same commit when this tree is published; nothing here creates a remote.

## Usage

```go
party, err := wsfed.FromFile("wsfed.json", nil)
request, err := party.Login(&wsfed.LoginOptions{RelayState: wsfed.String("/")})
who, err := party.HandleReply(wsfed.ReplyRequest{Method: "POST", URL: "/wsfed", Body: body}, []string{request.ID})
```

`RelayState` is a `*string` in this module; pass a pointer when the browser should return somewhere. JSON keys match the Node configuration: `realm`, `replyUrl`, `idpMetadata`, `privateKey`, `certificate`, `idpCa`, `idpEntityId`, `clockSkewSeconds`, `wantAssertionsEncrypted`, `allowUnsolicited`, `requestTokenType`, `signals`, `ssf`. `file:` and `env:` prefixes are accepted. The default subject attribute is `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`.

`signals` omitted or `true` is on. The resolved configuration omits the key in that case (`SignalsSet` stays false). `false` is kept, does not start a receiver, and does not require transmitter metadata. Sign-in is unchanged either way: WS-Federation does not send OAuth scopes. Any other value raises a config error whose message is `signals must be true or false`.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-go-demo \
  wsfed-caep generate-keys --config demo/wsfed.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-go-demo \
  wsfed-caep metadata --config demo/wsfed.json
```

The generated certificate's common name defaults to `wsfed-caep-go relying party` plus the realm, cut at 64 characters.

**Plain http.** Federation metadata from a URL and every Shared Signals transmitter call (configuration, JWKS, stream, poll) use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys and Shared Signals carry SETs and the bearer token. Redirects are not followed. A URL with userinfo is never loopback, and a URL holding whitespace or a control character is refused. The `*WsFedError` keeps the fetch's code (`metadata`, `ssf`) and its message names the scheme and host only. There is no opt-out. The relying party's own realm and reply URL may stay http: they are never fetched.

## Embedded PEP (build tag `iyapep`)

Ask iya-sts's authorization policy whether a signed-in person may act on a resource, through the embedded Remote PEP (the shared [`iya-pep-go`](https://github.com/rcbj/iya-pep-go) module; iya-sts [#1206](https://github.com/rcbj/iya-sts/issues/1206)). **[docs/remote-pep.md](docs/remote-pep.md) is the full guide**: setting up iya-sts, choosing `central` or `local`, every configuration member, obligations, policy-change events, operating it and troubleshooting.

The PEP is optional, as the Rust library's `pep` feature is. It is compiled only with the `iyapep` build tag, and without it nothing links `github.com/rcbj/iya-pep-go`. A `pep` section in a build without the tag is refused when the relying party is created: `pep is configured, and this build has no embedded PEP: build with -tags iyapep (github.com/rcbj/iya-pep-go)`. `go.mod` requires the module by its released version (`v0.1.0`), never by a commit. Both modes, `central` (AuthZEN at iya-sts) and `local` (decided in process), are compiled in with the tag.

```bash
go build -tags iyapep ./...
```

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```go
decision := party.DecideSession(receiver, sessionID, login, pep.Access{}.Of("read", "order", "42"))
status := decision.HTTPStatus() // 200 for a Permit, 403 for anything else
switch decision.Kind() {
case pep.KindPermit:
	// discharge decision.Obligations(), then serve
default:
	// pep.KindDeny or pep.KindUnavailable: 403, fail closed, never a Permit
}
```

`pdpUrl` defaults to the identity provider's entityID and `application` to the realm. Give the signals receiver `ReceiverOptions{Pep: party.EmbeddedPEP()}` so a `local` PEP hears of policy changes. The PEP's key must be its own: one that is `privateKey` or the receiver's TLS client key is refused.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md).

## State the library keeps

The session index and the replay cache need no configuration and are protected by default: index records are sealed with AES-256-GCM under a random in-memory key, the index, its lookups and the replay cache are keyed by HMACs, never by an identifier, and `Contains` (so `IsTracked` and `DecideSession`) holds a session to an absolute lifetime of 30 days (the idle timeout is off by default), `SetLifetimes(idle, absolute)` on the index to change them or turn an idle timeout on. Keys print as `[redacted]`. `HardenProcess()` and `LockMemory()` are opt-in. Every default, and what does not apply and why: [docs/token-cache.md](docs/token-cache.md).

## Goroutine safety

- **Share one `*wsfed.RelyingParty` across every request goroutine.** `Login`, `HandleReply`, `Metadata`, the sign-out helpers and `Decide` may run at once. A reply's assertion is accepted once, whichever goroutine delivers it first (the `MemoryReplayCache` records each assertion id under a lock).
- **`RefreshMetadata` may run while requests are served.** The identity provider's metadata is published atomically: each request reads one whole document, old or new. `rp.Idp()` returns the document in use; it is never changed in place, so do not change it either.
- **`rp.Config` is read-only after `Create` or `FromFile`.** Every request reads it; build a new `RelyingParty` to change the configuration.
- **Share one `*wsfed.SignalsReceiver`.** `Track`, `Untrack`, `PollOnce`, `Stream`, `Verify` and `Stop` may run at once with the background poll. Track and Untrack of one person are serialised under that person's lock, so the transmitter's last word about them is Add Subject exactly while a session of theirs is tracked. `Stream()` returns a copy.
- **Configure before `Start`.** Pass `ReceiverOptions` to `NewSignalsReceiver` and register handlers with `On` before `Start`. `onEnd` and the handlers run on the poll goroutine; take your own lock for state they share with request handlers, as the demo does.
- **`MemorySessionIndex` and `MemoryReplayCache` are safe for concurrent use.**

## Tests

```bash
docker build --target test .
```

The suite runs in a container.

`go test ./...` and `go test -tags iyapep ./...` (the test stage runs both; the embedded PEP's tests run with the tag and never skip) cover the stub IdP (a signed SAML assertion the library accepts), replay, metadata, the self-signed certificate, the SSF poll receiver, the setup script's signals behavior, the demo handler, and the `idpCa` trust chain (`wsfed/trust_chain_test.go`: the install script writes the whole four-certificate chain to the file `idpCa` names, and the library trusts that file, verifies the host name, and refuses a forged leaf in front of the real CA certificates). No live iya-sts. Every interoperability vector is verified through the provider that the algorithm table names (jwx v4, goxmldsig and crewjam/saml's xmlenc for the standard rows, this library's code for the post-quantum and other rows those libraries do not support yet; [docs/algorithms.md](docs/algorithms.md)).

`wsfed/concurrency_test.go` and `demo/concurrency_test.go` (`TestConcurrency…`) start goroutines together and repeat: sixteen users signing in at once, a reply consumed once, `RefreshMetadata` while requests are served, the replay cache and the session index under concurrent use, track and untrack of one person against a transmitter, a session-revoked for one user ending only theirs, poll against stop, eight demo users signing in and reading `/live-status` at once, the demo's App built once by concurrent first requests, and demo session expiry. The test stage runs the whole suite under `go test -race`, with and without `-tags iyapep`.

## Live sign-in

`python3 scripts/live_iya_sts.py` is the live half, on the host's Python. It starts a fresh iya-sts (main, memory mode, no persistence, no clustering) unless `IYA_STS_URL` is already set; `IYA_STS_IMAGE` starts one from an image you already have. It copies the checkout (without `demo/generated`) to a scratch build context, builds the demo image there, runs `wsfed-caep generate-keys` inside it, and registers the demo with `python3 scripts/configure_iya_sts.py`, which uses only the standard library and writes the trust chain where `idpCa` names it. It then builds the demo image again so it carries that chain, checks the image's copy matches (`idpCaInImage` in the result), and runs the demo with only the key pair and the IdP metadata mounted. The Go toolchain never runs on the host. The script signs in, emits credential-change, then session-revoked, and requires `GET /live-status` to show both. That JSON is `signedIn`, `subject`, `receiver`, and `events` of `type` and `jti`. It has no tokens. session-revoked leaves `signedIn` false. The last thing it prints is JSON with `"ok": true`.

```sh
python3 scripts/live_iya_sts.py
IYA_STS_IMAGE=iya-sts-live:main LIVE_STS_PORT=18561 LIVE_DEMO_PORT=18661 python3 scripts/live_iya_sts.py
```

The defaults are 18561 for iya-sts and 18661 for the demo. Do not bind host ports 3000, 8081, or 18481 to 18495. The containers are `iya-sts-live-wsfed-caep-go` and `wsfed-caep-go-live-demo`, and the script removes both.

iya-sts main sets the WS-Federation assertion SessionIndex to the assertion id. The CAEP session-revoked subject names the sign-on session, so the index finds nobody. The demo then ends, from the event handler (`App.Remember` in `demo/app.go`), the sessions whose person or email is the event's subject, and nobody else's; every signed-in user still sees every event on `/live-status`.

[`.github/workflows/nightly.yml`](.github/workflows/nightly.yml) runs `docker build --target test .` and then the live script at 07:22 UTC (`22 7 * * *`), and on `workflow_dispatch`. Push and pull-request CI stays in `tests.yml`.

## Layout

`wsfed/` library. `stubidp/` test identity provider. `demo/` HTTP handler. `cmd/wsfed-demo` and `cmd/wsfed-caep`. `scripts/configure_iya_sts.py` registers the demo with iya-sts; the container `PORT` wins over the shell `PORT`, and an explicit public URL wins over both. `scripts/trust_chain.py` saves iya-sts's listener CA trust chain. `scripts/live_iya_sts.py` is the live sign-in. `Dockerfile` and comment-free `docker-compose.yml` use `network_mode: host`, `ENV PORT=3000`, and a health check of `http://127.0.0.1:${PORT}/healthz`.

**Transaction identifiers.** In product mode iya-sts's `transactions.enforce` is `on`, and it refuses an `/admin-api` operation its index marks (`transaction: {"type":"api"}`, such as `roles/add-member` and `users/set-password`) unless the call carries an `Iya-Transaction-ID`. The install script reads `GET /admin-api` once and, before each marked call, creates a fresh identifier (`POST /admin-api/transactions` `{"operation":"<operationId>","type":"api"}`) with the same access token that makes the call, and sends it as that header; each identifier is used once and never printed. With no index, or a create iya-sts refuses (an older iya-sts answers 403 `transaction_forbidden`), the call goes without the header, which runs under `warn` or `off`. If it is then refused with `transaction_required`, the script stops and says what to do: run an iya-sts that lets a client-credentials token create an identifier (rcbj/iya-sts#2761), or set the realm's `transactions.enforce` to `warn`.

**Cookie names.** The demo's session cookie is `wsfed_caep_go_sid` and its sign-in request cookie `wsfed_caep_go_pending`, names no other demo uses: browsers do not separate cookies by port, so two demos on one host under a shared name such as `sid` would overwrite each other's sign-in.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Ask for a verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. Loopback realm and reply URLs follow the running port. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `200` and `ok` before the identity provider is dialed. The page links to `/login`, which redirects with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL handles the POST and sign-out cleanup. `POST /logout` signs out. A demo session lasts eight hours, or until the assertion's `SessionNotOnOrAfter` when that is sooner; each sign-in sweeps the expired ones. Demo JSON uses `file:` placeholders and omits `signals`. Do not commit `demo/generated`.

## iya-sts trust chain (`idpCa`)

`idpCa` names iya-sts's TLS listener CA trust chain; in `demo/wsfed.json` it is `file:generated/idp-ca.pem` (relative to `demo/`). The library adds every certificate in that file to its `x509.CertPool` and verifies the host name (a DNS name or an IP literal against the certificate's SAN), so a whole chain works and the path ends at the Root. It reads it for an `https` metadata fetch and for the Shared Signals receiver.

`scripts/configure_iya_sts.py` writes it on every run (through `scripts/trust_chain.py`'s `save_trust_chain()`): the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that endpoint is missing. It prints the path, the trust anchor's subject, and its SHA-256; compare the anchor with the Root CA on iya-sts's Server configuration, PKI page. The fetch itself is not verified (trust on first use). `python3 scripts/trust_chain.py --config demo/wsfed.json --idp https://localhost:8081` refreshes only the chain. A generated test-user password is never printed: it goes to `demo/generated/<user>.password` (mode 0600), and the script prints that path.

The demo image build copies that file in: `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated/` (the key pair, the metadata and any password stay out), and `COPY demo demo`, after `go build`, puts it at `/app/demo/generated/idp-ca.pem`, where `idpCa` names it. A build with no chain file yet (a fresh clone, CI) still succeeds and carries none. Generate the key pair in the image, run the install script, then build the image again; after running the install script against a different iya-sts, rebuild (`docker compose up --build`). Compose also mounts `demo/generated`, which holds the same file.

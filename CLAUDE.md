<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# wsfed-caep

Go port of the server-side WS-Federation relying party. Import `github.com/rcbj/wsfed-caep-go/wsfed`. Module `github.com/rcbj/wsfed-caep-go`. License MIT (`LICENSE`). A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. When this tree is published, `develop` and `main` are the same commit.

## Usage

`wsfed.FromFile("wsfed.json", nil)`, then `Login` and `HandleReply`. JSON keys are the Node keys. Exported methods are Go names: `FromFile`, `Login`, `HandleReply`, `ResolveConfig`, `ReadConfigFile`.

The party accepts SAML 2.0 assertions with bearer confirmation `urn:oasis:names:tc:SAML:2.0:cm:bearer`. It reads IdP metadata, writes RP metadata, verifies XML signatures (every method in README [Signature algorithms](README.md#signature-algorithms)), decrypts encrypted elements, and caches assertion ids. Status success is `urn:oasis:names:tc:SAML:2.0:status:Success`. The default subject attribute is `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`. `wsfed-caep generate-keys` writes a self-signed RSA key pair. The subject key identifier is the SHA-1 of the PKCS#1 public key.

## signals

Omitted or `true` means on. The resolved configuration leaves `SignalsSet` false in that case, which is the omitted key. `false` sets `SignalsSet` and `Signals` false. It does not start the receiver and does not require transmitter metadata. The relying party never starts the receiver itself; `SignalsReceiver` is separate. `Stop` waits until the background poll loop has finished. Sign-in does not change when signals are off, because WS-Federation does not send OAuth scopes. A non-boolean raises a config error: `signals must be true or false`. The shipped demo omits the key.

**Plain http (#7).** `send` in `wsfed/httpclient.go` is the one place every fetch goes through (metadata URL, SSF configuration, JWKS, stream and poll). `refusePlainHTTP` parses with `net/url` and refuses plain `http://` to a host that is not loopback (`127.0.0.0/8`, `::1`, `localhost`) before connecting, without resolving a name, naming only the scheme and host[:port]; userinfo is never loopback, and `refuseUnsafeCharacters` refuses whitespace and control characters first. Redirects are not followed (`CheckRedirect` returns `http.ErrUseLastResponse`), so the checked URL is the only one dialled. No opt-out. `wsfed/plain_http_test.go` covers it; `http://0.0.0.0:<port>` reaches a 127.0.0.1 listener on Linux, so no accepted connection proves none was opened.

## Tests

```bash
docker build --target test .
```

The `test` stage runs `go test ./...` in `golang:1.27-bookworm`. GitHub Actions uses that command. Do not run the Go toolchain on the host. The demo image does not run the suite.

Go covers the stub IdP (a signed SAML assertion the library accepts), replay, metadata, the self-signed certificate, the SSF poll receiver, the embedded PEP (`wsfed/pep_test.go`, run with `-tags iyapep`, which does not skip; `wsfed/pep_off_test.go` without the tag), the setup script's signals and `--pep` behavior, the demo handler, and the `idpCa` trust chain (`wsfed/trust_chain_test.go`). No live iya-sts. XML signatures use the canonicalizers of `github.com/russellhaering/goxmldsig` (the one the Reference lists; inclusive C14N 1.0 when it lists none) and the SignatureMethod table in `wsfed/sigxml.go`. This tree does not wrap another WS-Federation relying party.

### Live sign-in and nightly

`python3 scripts/live_iya_sts.py` is the live half, on the host's Python. It starts a fresh iya-sts (main, memory mode, persistence and clustering off, no workers) unless `IYA_STS_URL` is set, or from `IYA_STS_IMAGE` when that is set. Its order is install script, then demo image build, then run: it copies the checkout (no `demo/generated`, `.git`) to a scratch context, builds the demo image there, runs `wsfed-caep generate-keys` inside it, registers the demo with `python3 scripts/configure_iya_sts.py` (standard library only, no `wsfed_caep` Python import, no Go toolchain; it writes the chain), builds again (only the `demo/` layer changes), checks the image's `demo/generated/idp-ca.pem` equals the saved file (`idpCaInImage` in the result), runs the demo with `rp.key`, `rp.crt` and `idp-metadata.xml` mounted file by file (never a CA, never a rewritten `idpCa`), signs in through `/authn-api`, emits credential-change and then session-revoked through `/admin-api/caep/emit`, and requires `GET /live-status` to show both, with `signedIn` false after the second. Secrets reach docker as `-e NAME` from the environment, and the driver logs no line derived from the test user's password. Ports default to `LIVE_STS_PORT=18561` and `LIVE_DEMO_PORT=18661`; never 3000, 8081, or 18481 to 18495. Containers: `iya-sts-live-wsfed-caep-go`, `wsfed-caep-go-live-demo`. `--pep` or `LIVE_PEP=1` passes `--pep local` to the install script and then requires `GET /orders/42` and `GET /attribute-protected` permitted and a write of the order denied. A second run against an already-registered relying party needs a fresh iya-sts.

`GET /live-status` is JSON: `signedIn`, `subject`, `receiver`, and `events` (`type` as the full CAEP URI, and `jti`). No tokens or assertions. iya-sts main sets the assertion SessionIndex to the assertion id, so a session-revoked event finds nobody in the index. `App.Remember` in `demo/app.go` then ends the demo's one session and untracks it. That is demo code; the library is unchanged.

`.github/workflows/nightly.yml` runs `docker build --target test .` and then `python3 scripts/live_iya_sts.py` at 07:22 UTC (`22 7 * * *`), and on `workflow_dispatch`. `tests.yml` has no schedule.

## Layout

`wsfed/` library. `demo/` handler and `cmd/wsfed-demo`. `scripts/configure_iya_sts.py` registers the demo with iya-sts; the container `PORT` wins over the shell `PORT`, and an explicit public URL wins over both. `scripts/trust_chain.py` saves the trust chain. `scripts/live_iya_sts.py` is the live sign-in. `docs/remote-pep.md` is the embedded PEP. `Dockerfile` and comment-free `docker-compose.yml` use `network_mode: host`, `ENV PORT=3000`, and a health check of `http://127.0.0.1:${PORT}/healthz`. The test stage and the demo stage both `go mod download` `github.com/rcbj/iya-pep-go`; the test stage runs `go test ./...` and `go test -tags iyapep ./...`, and the demo stage builds both binaries with `-tags iyapep`. The base image stays `golang:1.27-bookworm`.

## Embedded PEP

A `pep` object in the configuration is `github.com/rcbj/iya-pep-go`. **The PEP is compiled only with the build tag `iyapep`**: `wsfed/pep.go` and `demo/pep.go` carry it, `wsfed/pep_off.go` and `demo/pep_off.go` are the build without it (a `pep` section is refused when the relying party is created, naming the tag), and `wsfed/pep_hook.go` is all the rest of the package sees of the PEP (`EmbeddedPEP`, the event type and stream states as strings), so no other file imports `iya-pep-go`. A new use of the PEP goes through `EmbeddedPEP`, or `go list -deps ./...` without the tag starts naming iya-pep-go. `go.mod` requires the module by its released version (`v0.1.0`), never by a commit. `Create` binds it after metadata refresh: `pdpUrl` defaults to the IdP entityID and `application` to the realm. `pep.PEMThumbprint` refuses a key shared with `privateKey` or with `ssf.clientKey`. `Decide` with no section is Unavailable. `DecideSession` denies an ended or untracked sign-in without asking. Only a Permit is HTTP 200. The receiver adds the person at sign-in and removes them when their last sign-in ends. It adds the application at start when the PEP wants `pep-policies-changed` (local mode, or a central Permit cache) and does not remove it. A subject-call refusal is counted and does not fail the sign-in. `docs/remote-pep.md` is the operator page. The demo's `GET /attribute-protected` needs `attr1=abc123`. `GET /orders/42` needs a sign-in with an `acr`. Both are 401 signed out.

## Demo

`PORT` defaults to 3000. Loopback realm and reply URLs follow the running port. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `200` and `ok`. `GET /live-status` is described above. The page links to `/login`, which redirects with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL handles the POST and sign-out cleanup. `POST /logout` signs out. Demo JSON uses `file:` placeholders. Do not commit `demo/generated`.

## Trust chain (`idpCa`)

`idpCa` (default `file:generated/idp-ca.pem`, relative to `demo/`) is iya-sts's TLS listener CA trust chain. `scripts/configure_iya_sts.py` writes it on every run through `scripts/trust_chain.py`'s `save_trust_chain()` (wsfed-caep-rust's copy; its CLI reads `--config`/`WSFED_CONFIG` and `--idp`/`IYA_STS_URL`): the whole chain from `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), falling back to the handshake's chain, and prints the path, the anchor's subject and SHA-256. It used to keep only the root from the handshake, and only when the file was missing. It never prints a generated test-user password: that goes to `demo/generated/<user>.password` (0600). `wsfed/httpclient.go` already adds every PEM block to an `x509.CertPool` and leaves Go's verifier on, which checks the host name and accepts only a presented chain that verifies to an anchor from the file, so the library needed no change. The demo image carries the chain from build time: `.dockerignore` is `demo/generated/*` then `!demo/generated/idp-ca.pem` (until then it excluded only `.git`, so `COPY . .` baked in the key pair), and the demo stage's `COPY demo demo` (after `go build`, which gets only `go.*`, `wsfed`, `stubidp`, `cmd`, `demo/app.go` and `demo/public`, so a new chain does not rebuild the binaries) lands it at `/app/demo/generated/idp-ca.pem`. With no chain file the same COPY carries nothing from `demo/generated` and the build succeeds. Rebuild the image after re-running the install script against a different iya-sts. `wsfed/trust_chain_test.go` serves HTTPS from a Go-made four-certificate chain and checks the install script writes all four (replacing a stale single certificate) with the anchor's subject and SHA-256, that the refresh entry point does too, that the library trusts the saved file (and the root alone), checks the host name (127.0.0.1 by IP SAN accepted, localhost refused), and refuses a forged leaf followed by the real CA certificates.

## Signature algorithms

README [Signature algorithms](README.md#signature-algorithms) is the one list of what is verified (JWS and XML SignatureMethod URIs, certificate keys, runtime); do not repeat it here. Code: `wsfed/sigalgs.go` (shared, word for word apart from the package line, with the other Go auth libraries: change them together), `wsfed/ssf_jws.go`, `wsfed/sigxml.go`, `wsfed/signature.go`; `jwkFitsAlg` decides which JWKs may verify an algorithm. An algorithm goes on an allow-list only with a vector in `wsfed/testdata/sig-interop` that verifies; `wsfed/sig_vectors_internal_test.go` fails otherwise. An ECDSA assertion from iya-sts nested in a RSTR fails its digest (rcbj/iya-sts#2692: no exc-c14n Transform, so inclusive C14N applies); `TestEmbeddedAssertionUsesTheListedCanonicalization` holds that. Do not "fix" it by assuming exclusive.

The same README section's *Signed by the library* and README [Encryption algorithms](README.md#encryption-algorithms) say exactly what the library signs (`SignEnveloped`, rsa-sha256 only; `CreateSelfSignedKeyPair`, sha256WithRSAEncryption; the PEP's ES256/RS256 through `iya-pep-go`) and decrypts (`decryptElement` in `wsfed/encryption.go`: RSA-OAEP key transport, AES-GCM/CBC content; `encryptionMethods` in `wsfed/metadata.go`). Keep them equal to that code (#49).

## Releases

A Go module publishes through its tag. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `release.yml` then asks the module proxy to fetch the version.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.

<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# wsfed-caep

Server-side WS-Federation relying party for Go. It accepts SAML 2.0 bearer assertions, reads identity-provider federation metadata, writes relying-party metadata, verifies XML signatures, decrypts encrypted assertions, NameIDs and attributes (see [Encryption algorithms](#encryption-algorithms)), and remembers assertion ids so a bearer token cannot be replayed. A Shared Signals poll receiver for CAEP and RISC is included. The relying party does not start that receiver.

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

## Signature algorithms

What this relying party verifies, what it signs, and (in [Encryption algorithms](#encryption-algorithms)) what it decrypts.

### Verified

Every signature an iya-sts identity provider can put on what this library receives is verified: JWS on Security Event Tokens (`wsfed/sigalgs.go`, `wsfed/ssf_jws.go`) and XML Signature on the SAML 2.0 assertion in the RequestSecurityTokenResponse (`wsfed/sigxml.go`, `wsfed/signature.go`). The verifier takes the algorithm from its own list and the key, never from the token alone.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length |
| `PS384` | JWS, RSASSA-PSS with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length |
| `PS512` | JWS, RSASSA-PSS with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length |
| `ES256` | JWS, ECDSA P-256 with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-256`; fixed-width `r \|\| s`, never DER |
| `ES384` | JWS, ECDSA P-384 with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-384`; fixed-width `r \|\| s` |
| `ES512` | JWS, ECDSA P-521 with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-521`; fixed-width `r \|\| s` |
| `ES256K` | JWS, ECDSA secp256k1 with SHA-256 (RFC 8812) | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `secp256k1` |
| `EdDSA` | JWS, EdDSA (RFC 8037): Ed25519 or Ed448 | Security Event Tokens (`VerifyCompactJWS`) | `OKP` key; its `crv` (`Ed25519` or `Ed448`) decides the curve. Ed448 with an empty context |
| `Ed25519` | JWS, Ed25519 (RFC 9864 name) | Security Event Tokens (`VerifyCompactJWS`) | `OKP` key on `Ed25519` only. iya-sts never signs with this name; the test proves it with a locally made token |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-65`; pure, empty context |
| `ML-DSA-87` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-87`; pure, empty context |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; pure, empty context; draft name |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; pure, empty context; draft name |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -07; draft name |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 name (dropped from -07) |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 name (dropped from -07); SHAKE256 pre-hash, 64 octets |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 with SHA-256 (RFC 9231) | the SAML 2.0 assertion in the RSTR | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA PKCS#1 v1.5 with SHA-384 (RFC 9231) | the SAML 2.0 assertion in the RSTR | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA PKCS#1 v1.5 with SHA-512 (RFC 9231) | the SAML 2.0 assertion in the RSTR | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA with SHA-256 (RFC 9231) | the SAML 2.0 assertion in the RSTR | EC certificate key on P-256, P-384 or P-521; raw `r \|\| s` (XML Signature 1.1), DER also read. See rcbj/iya-sts#2692 below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA with SHA-384 (RFC 9231) | the SAML 2.0 assertion in the RSTR | As ecdsa-sha256 |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | the SAML 2.0 assertion in the RSTR | Certificate key id-ml-dsa-44 (RFC 9881); pure, empty context; draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | the SAML 2.0 assertion in the RSTR | Certificate key id-ml-dsa-65 (RFC 9881); pure, empty context; draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | the SAML 2.0 assertion in the RSTR | Certificate key id-ml-dsa-87 (RFC 9881); pure, empty context; draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | the SAML 2.0 assertion in the RSTR | Certificate key id-slh-dsa-sha2-128s (RFC 9909); pure, empty context; draft URI |

- **Certificate keys (XML).** The signing key is the identity provider's certificate from the configuration or its metadata; a KeyInfo certificate is never trusted on its own. Accepted keys: RSA of 2048 bits or more, EC on P-256, P-384 or P-521, ML-DSA-44/65/87 (`2.16.840.1.101.3.4.3.17`-`.19`) and SLH-DSA-SHA2-128s (`2.16.840.1.101.3.4.3.20`), parameters absent; the post-quantum subjectPublicKeyInfo is read with `encoding/asn1`. A certificate whose key does not fit the SignatureMethod never verifies. The DigestMethod is SHA-256, SHA-384 or SHA-512, read from the Reference.
- **Composites.** draft-ietf-jose-pq-composite-sigs-07 and the -03 encodings (raw ECDSA public key `x || y` and signature `r || s`) are both accepted; both the ML-DSA half and the traditional half must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. Registered names: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (RFC 9964), `ES256K` (RFC 8812), `EdDSA` (RFC 8037), `Ed25519` (RFC 9864); the SLH-DSA names and the seven composite names are draft names. The post-quantum XML URIs come from an individual Internet-Draft, draft-eastlake-rfc9231bis-xmlsec-uris-11, and may change.
- **Keys (JWS).** The key comes from the transmitter's JWKS, chosen by `kid` (every key that fits when the token has none). It must fit the algorithm (`jwkFitsAlg`): `RSA` for RS*/PS*, `EC` on the algorithm's curve, `OKP` on Ed25519 or Ed448 for `EdDSA` and on Ed25519 for `Ed25519`, an `AKP` key whose `alg` names the algorithm. A key with `use` other than `sig`, or an `alg` other than the token's, is skipped. RSA under 2048 bits is refused.
- **Refused.** A token with no `alg`, `none`, `HS256`/`HS384`/`HS512` (a Security Event Token is never verified with a shared secret), any other name not in the table (including the RFC 9864 names `Ed448`, `ESP256`, `ESP384`, `ESP512`), a `crit` header, SHA-1 XML methods and digests (`rsa-sha1`), and any canonicalization or Transform other than enveloped-signature, Canonical XML 1.0 and Exclusive XML Canonicalization (with or without comments).
- **Canonicalization.** When a Reference lists no canonicalization Transform (only enveloped-signature, or none), the reference is serialized with inclusive Canonical XML 1.0, as XML Signature section 4.4.3.2 requires. Exclusive canonicalization is never assumed.
- **rcbj/iya-sts#2692.** Until it is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested, and in WS-Federation the assertion is always nested in the RSTR. iya-sts omits the exclusive-c14n Transform on its ECDSA signatures, so the inclusive form carries the enclosing namespaces. ECDSA-signed iya-sts tokens therefore do not verify with this relying party yet; RSA and post-quantum ones do. This library follows XML Signature and does not work around it.
- **Runtime.** Go 1.27 or later (`go.mod`; the images use `golang:1.27`). RSA, ECDSA on the NIST curves, Ed25519 and ML-DSA (`crypto/mldsa`) are Go's standard library. Ed448 and SLH-DSA come from [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) v1.6.5 (BSD-3-Clause) and secp256k1 from [`github.com/decred/dcrd/dcrec/secp256k1/v4`](https://github.com/decred/dcrd) v4.4.1 (ISC); the standard library has neither. Canonicalization is [`github.com/russellhaering/goxmldsig`](https://github.com/russellhaering/goxmldsig) v1.6.1 (Apache-2.0).
- **Interop.** `wsfed/testdata/sig-interop` holds vectors produced by iya-sts's own signer (data only). `wsfed/sig_vectors_internal_test.go` runs every one through the Security Event Token receiver or the XML signature check, and fails if an algorithm on either allow-list has no vector that verifies.

### Signed by the library

WS-Federation itself signs nothing here. The sign-in request (`wa=wsignin1.0`, `RelyingParty.Login`) and the sign-out request (`wa=wsignout1.0`, `RelyingParty.Logout`) are plain query strings, as passive WS-Federation defines them, and the relying-party metadata (`WriteRPMetadata`) is written unsigned. The relying party's `privateKey` is used to decrypt (below), not to sign. What the library does sign:

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| An enveloped XML signature from the exported helper `SignEnveloped` (`wsfed/signature.go`). No sign-in, sign-out or metadata path calls it; the stub identity provider (`stubidp`) uses it. | SignatureMethod `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (RSASSA-PKCS1-v1_5, SHA-256) only; DigestMethod `http://www.w3.org/2001/04/xmlenc#sha256`; CanonicalizationMethod and Reference Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` + `http://www.w3.org/2001/10/xml-exc-c14n#`; the certificate in `KeyInfo/X509Data` | the only one | An `*rsa.PrivateKey` the caller passes; no size check | Not configurable |
| The self-signed certificate from `wsfed-caep generate-keys` and the exported `CreateSelfSignedKeyPair` (`wsfed/x509util.go`) | `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`) | the only one | A new RSA key: 3072 bits by default; the CLI takes `--bits` 2048, 3072 or 4096, and the function refuses fewer than 2048 bits | `--bits` (CLI) or the `bits` argument |
| The embedded PEP's RFC 7523 self-assertion and its DPoP proofs (build tag `iyapep` only), signed by the [`iya-pep-go`](https://github.com/rcbj/iya-pep-go) dependency, not by this module | `ES256` for an EC P-256 `pep.assertionKey`, `RS256` for an RSA one | follows the key | EC P-256, or RSA of 2048 bits or more | `pep.assertionKey` ([docs/remote-pep.md](docs/remote-pep.md)) |

The Shared Signals receiver's mutual-TLS client identity (`ssf.clientCertificate`/`ssf.clientKey`, else `certificate`/`privateKey`) signs only inside the TLS handshake, which Go's `crypto/tls` does.

## Encryption algorithms

The library performs no encryption. It decrypts what an identity provider encrypted to the relying party's `certificate`, with its `privateKey`: **RSA of 2048 bits or more, EC P-256/P-384/P-521, or ML-KEM-512/768/1024** (PEM PKCS #8; PKCS #1 and SEC 1 too; ML-KEM per RFC 9935 in the seed or seed-and-expanded form; `loadPrivateKey` in `wsfed/config.go`), and the certificate must be that key's. `decryptElement` (`wsfed/encryption.go`) calls `xmlDecrypt` (`wsfed/xmlenc.go`, shared with saml2-sp-go) for each element below. **Every cryptographic failure** (wrong key, OAEP, key unwrap, KEM ciphertext, GCM tag, CBC padding) **is the one error** "the encrypted element cannot be decrypted with this relying party's key"; only an algorithm or structure that is not accepted gets its own message, before any cryptography. Every `xenc:EncryptedKey` under the element is tried. TLS to the metadata URL and the Shared Signals transmitter is Go's `crypto/tls`, not this library's.

**Decryption (identity provider → relying party)**

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| `saml:EncryptedAssertion` in the RSTR (or a bare `xenc:EncryptedData` in its place), `saml:EncryptedID` in the Subject, `saml:EncryptedAttribute` in an AttributeStatement | **RSA-OAEP**: `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (MGF1-SHA-1) and `http://www.w3.org/2009/xmlenc11#rsa-oaep` (MGF `xmlenc11#mgf1sha1` default, `#mgf1sha224/256/384/512`); DigestMethod SHA-1 (default), `xmlenc#sha256`, `xmldsig-more#sha384`, `xmlenc#sha512`, **independent of the MGF hash**; `OAEPparams` honoured. **ECDH-ES**: `EncryptedKey` method `http://www.w3.org/2001/04/xmlenc#kw-aes128`/`192`/`256` with `xenc:AgreementMethod` `http://www.w3.org/2009/xmlenc11#ECDH-ES` and `xenc11:ConcatKDF` (SHA-256/384/512), originator `dsig11:ECKeyValue` on the key's curve. **ML-KEM**: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` with `http://www.w3.org/2021/04/xmldsig-more#hkdf` (PRF hmac-sha256/384/512, Info, `KeyLength` = the cipher's): content key = HKDF(ML-KEM.Decaps(CipherValue)) | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm`; `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` **only with `allowCbcDecryption`** (padding per XML Encryption: only the last octet, 1 to 16, is defined) | `rsa-1_5`; any other transport, agreement or KDF; CBC without the opt-in; TripleDES and other ciphers; a curve or ML-KEM set that is not the key's; no `EncryptedKey` | `privateKey` + `certificate` (both or neither); `allowCbcDecryption` (default `false`); `wantAssertionsEncrypted: true` refuses an unencrypted assertion and needs them |

The decrypted assertion must still carry a valid signature from the identity provider (*Verified*); decryption never stands in for it. iya-sts itself encrypts no WS-Federation token today (OUTBOUND_SPEC 7); the algorithms above are what iya-sts uses for SAML, so the same certificate works when it does.

**Encryption keys in metadata.** `WriteRPMetadata` (`wsfed/metadata.go`, `metadataEncryptionMethods`) publishes an RSA or ML-KEM `certificate` in `<md:KeyDescriptor use="encryption">` with exactly the methods that key decrypts: the GCM ciphers (and the CBC ones when `allowCbcDecryption` is on, through `RelyingParty`'s metadata), then `xmlenc11#rsa-oaep` and `rsa-oaep-mgf1p`, or the `ml-kem-*` URI. **An EC certificate is not published**: iya-sts refuses metadata with an EC encryption key until [rcbj/iya-sts#2710](https://github.com/rcbj/iya-sts/issues/2710). An EC `privateKey` also serves as the Shared Signals TLS client key; an ML-KEM one cannot, so give `ssf.clientCertificate`/`ssf.clientKey` with it.

**Making an EC or ML-KEM key.** `generate-keys` makes RSA only. With OpenSSL 3.5 (an ML-KEM certificate cannot sign itself and Go's `crypto/x509` cannot write one, so another key issues it):

```sh
openssl genpkey -algorithm ML-KEM-768 -out rp.key
openssl pkey -in rp.key -pubout -out rp.pub
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out issuer.key
openssl req -x509 -new -key issuer.key -subj "/CN=my-rp issuer" -days 1095 -out issuer.crt
printf '[v3]\nkeyUsage=critical,keyEncipherment\nbasicConstraints=CA:FALSE\n' > enc.ext
openssl x509 -new -force_pubkey rp.pub -subj "/CN=my-rp" -CA issuer.crt -CAkey issuer.key -days 1095 -extfile enc.ext -extensions v3 -out rp.crt
```

**Interop.** `wsfed/testdata/outbound/xmlenc` holds iya-sts's own EncryptedAssertions (ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, EC P-256; data only). `TestXMLEncVectors` (`wsfed/xmlenc_internal_test.go`) decrypts every one, checks a key of the same type that is not the recipient's fails with the one error, and fails if an accepted key transport has no passing vector.

RSA, ECDH, ML-KEM-768/1024, HKDF and AES are Go's standard library; ML-KEM-512 is `github.com/cloudflare/circl` (already a dependency); no build tag gates it.

**Other cryptography.** Sign-in request ids (the `id` in `wctx`): 20 octets from `crypto/rand`, hex. Replay cache (`MemoryReplayCache`): assertion ids kept verbatim, not hashed. `generate-keys`: the subject and authority key identifiers are the SHA-1 of the PKCS#1 public key (an identifier, not a security function); certificate serials are 16 octets from `crypto/rand`. With `iyapep`, the PEP's key is compared with `privateKey` and the receiver's TLS key by RFC 7638 thumbprint (SHA-256). No PKCE, no session cookie and no state MAC: the session is the application's.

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

`go test ./...` and `go test -tags iyapep ./...` (the test stage runs both; the embedded PEP's tests run with the tag and never skip) cover the stub IdP (a signed SAML assertion the library accepts), replay, metadata, the self-signed certificate, the SSF poll receiver, the setup script's signals behavior, the demo handler, and the `idpCa` trust chain (`wsfed/trust_chain_test.go`: the install script writes the whole four-certificate chain to the file `idpCa` names, and the library trusts that file, verifies the host name, and refuses a forged leaf in front of the real CA certificates). No live iya-sts.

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

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Ask for a verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. Loopback realm and reply URLs follow the running port. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `200` and `ok` before the identity provider is dialed. The page links to `/login`, which redirects with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL handles the POST and sign-out cleanup. `POST /logout` signs out. A demo session lasts eight hours, or until the assertion's `SessionNotOnOrAfter` when that is sooner; each sign-in sweeps the expired ones. Demo JSON uses `file:` placeholders and omits `signals`. Do not commit `demo/generated`.

## iya-sts trust chain (`idpCa`)

`idpCa` names iya-sts's TLS listener CA trust chain; in `demo/wsfed.json` it is `file:generated/idp-ca.pem` (relative to `demo/`). The library adds every certificate in that file to its `x509.CertPool` and verifies the host name (a DNS name or an IP literal against the certificate's SAN), so a whole chain works and the path ends at the Root. It reads it for an `https` metadata fetch and for the Shared Signals receiver.

`scripts/configure_iya_sts.py` writes it on every run (through `scripts/trust_chain.py`'s `save_trust_chain()`): the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that endpoint is missing. It prints the path, the trust anchor's subject, and its SHA-256; compare the anchor with the Root CA on iya-sts's Server configuration, PKI page. The fetch itself is not verified (trust on first use). `python3 scripts/trust_chain.py --config demo/wsfed.json --idp https://localhost:8081` refreshes only the chain. A generated test-user password is never printed: it goes to `demo/generated/<user>.password` (mode 0600), and the script prints that path.

The demo image build copies that file in: `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated/` (the key pair, the metadata and any password stay out), and `COPY demo demo`, after `go build`, puts it at `/app/demo/generated/idp-ca.pem`, where `idpCa` names it. A build with no chain file yet (a fresh clone, CI) still succeeds and carries none. Generate the key pair in the image, run the install script, then build the image again; after running the install script against a different iya-sts, rebuild (`docker compose up --build`). Compose also mounts `demo/generated`, which holds the same file.

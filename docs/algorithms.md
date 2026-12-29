---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

What this relying party verifies, what it signs, and (in [Encryption algorithms](#encryption-algorithms)) what it decrypts.

### Verified

**Provider.** `standard` is a maintained library: [`github.com/lestrrat-go/jwx/v4`](https://github.com/lestrrat-go/jwx) v4.9.0 (MIT) parses and verifies JWS, with its released ES256K module [`github.com/jwx-go/es256k/v4`](https://github.com/jwx-go/es256k) v4.0.4 (MIT); [`github.com/russellhaering/goxmldsig`](https://github.com/russellhaering/goxmldsig) v1.6.2 (Apache-2.0) verifies XML Signatures. `iya` is this library's own code, kept for what no released library supports yet: jwx has no SLH-DSA, its composite ML-DSA module is experimental, and EdDSA on an Ed448 key is not offered (its Ed448 module registers only the RFC 9864 name `Ed448`); goxmldsig verifies ECDSA only as ASN.1 DER (XML Signature 1.1 and iya-sts use raw `r || s`), has no post-quantum method and cannot be given one. The iya JWS algorithms are registered with jwx (`jws.RegisterVerifier`, `jws.RegisterSigner`) once per process, so jwx still parses and checks every token; the iya XML methods are chosen on the SignatureMethod before goxmldsig is called. One table chooses the provider of each algorithm (`jwsProviders` in `wsfed/joseprovider.go`, `xmlProviders` in `wsfed/xmlprovider.go`), and the tests list every `iya` row with the release it waits for. The checks above both providers (the lists below, the key bound to the algorithm, RSA of 2048 bits or more, exactly one Reference naming the element, the configured certificates only) are the library's and are the same for both. Base64url segments of a JWS, and a JWK's members, are decoded strictly.

Every signature an iya-sts identity provider can put on what this library receives is verified: JWS on Security Event Tokens (`wsfed/sigalgs.go`, `wsfed/ssf_jws.go`) and XML Signature on the SAML 2.0 assertion in the RequestSecurityTokenResponse (`wsfed/sigxml.go`, `wsfed/signature.go`). The verifier takes the algorithm from its own list and the key, never from the token alone.

| Algorithm | Kind | Verified on | Notes | Provider |
|---|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more | standard (jwx) |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more | standard (jwx) |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more | standard (jwx) |
| `PS256` | JWS, RSASSA-PSS with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length | standard (jwx) |
| `PS384` | JWS, RSASSA-PSS with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length | standard (jwx) |
| `PS512` | JWS, RSASSA-PSS with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length | standard (jwx) |
| `ES256` | JWS, ECDSA P-256 with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-256`; fixed-width `r \|\| s`, never DER | standard (jwx) |
| `ES384` | JWS, ECDSA P-384 with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-384`; fixed-width `r \|\| s` | standard (jwx) |
| `ES512` | JWS, ECDSA P-521 with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-521`; fixed-width `r \|\| s` | standard (jwx) |
| `ES256K` | JWS, ECDSA secp256k1 with SHA-256 (RFC 8812) | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `secp256k1` | standard (jwx, es256k) |
| `EdDSA` | JWS, EdDSA (RFC 8037): Ed25519 or Ed448 | Security Event Tokens (`VerifyCompactJWS`) | `OKP` key; its `crv` (`Ed25519` or `Ed448`) decides the curve. Ed448 with an empty context | standard (jwx) on Ed25519; iya on Ed448 |
| `Ed25519` | JWS, Ed25519 (RFC 9864 name) | Security Event Tokens (`VerifyCompactJWS`) | `OKP` key on `Ed25519` only. iya-sts never signs with this name; the test proves it with a locally made token | standard (jwx) |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context | standard (jwx) |
| `ML-DSA-65` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-65`; pure, empty context | standard (jwx) |
| `ML-DSA-87` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-87`; pure, empty context | standard (jwx) |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; pure, empty context; draft name | iya |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; pure, empty context; draft name | iya |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name | iya |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name | iya |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -07; draft name | iya |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name | iya |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name | iya |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 name (dropped from -07) | iya |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 name (dropped from -07); SHAKE256 pre-hash, 64 octets | iya |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 with SHA-256 (RFC 9231) | the SAML 2.0 assertion in the RSTR | RSA certificate key of 2048 bits or more | standard (goxmldsig) |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA PKCS#1 v1.5 with SHA-384 (RFC 9231) | the SAML 2.0 assertion in the RSTR | RSA certificate key of 2048 bits or more | standard (goxmldsig) |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA PKCS#1 v1.5 with SHA-512 (RFC 9231) | the SAML 2.0 assertion in the RSTR | RSA certificate key of 2048 bits or more | standard (goxmldsig) |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA with SHA-256 (RFC 9231) | the SAML 2.0 assertion in the RSTR | EC certificate key on P-256, P-384 or P-521; raw `r \|\| s` (XML Signature 1.1), DER also read. See rcbj/iya-sts#2692 below | iya |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA with SHA-384 (RFC 9231) | the SAML 2.0 assertion in the RSTR | As ecdsa-sha256 | iya |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | the SAML 2.0 assertion in the RSTR | Certificate key id-ml-dsa-44 (RFC 9881); pure, empty context; draft URI | iya |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | the SAML 2.0 assertion in the RSTR | Certificate key id-ml-dsa-65 (RFC 9881); pure, empty context; draft URI | iya |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | the SAML 2.0 assertion in the RSTR | Certificate key id-ml-dsa-87 (RFC 9881); pure, empty context; draft URI | iya |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | the SAML 2.0 assertion in the RSTR | Certificate key id-slh-dsa-sha2-128s (RFC 9909); pure, empty context; draft URI | iya |

- **Certificate keys (XML).** The signing key is the identity provider's certificate from the configuration or its metadata; a KeyInfo certificate is never trusted on its own. Accepted keys: RSA of 2048 bits or more, EC on P-256, P-384 or P-521, ML-DSA-44/65/87 (`2.16.840.1.101.3.4.3.17`-`.19`) and SLH-DSA-SHA2-128s (`2.16.840.1.101.3.4.3.20`), parameters absent; the post-quantum subjectPublicKeyInfo is read with `encoding/asn1`. A certificate whose key does not fit the SignatureMethod never verifies. The DigestMethod is SHA-256, SHA-384 or SHA-512, read from the Reference.
- **Composites.** draft-ietf-jose-pq-composite-sigs-07 and the -03 encodings (raw ECDSA public key `x || y` and signature `r || s`) are both accepted; both the ML-DSA half and the traditional half must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. Registered names: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (RFC 9964), `ES256K` (RFC 8812), `EdDSA` (RFC 8037), `Ed25519` (RFC 9864); the SLH-DSA names and the seven composite names are draft names. The post-quantum XML URIs come from an individual Internet-Draft, draft-eastlake-rfc9231bis-xmlsec-uris-11, and may change.
- **Keys (JWS).** The key comes from the transmitter's JWKS, chosen by `kid` (every key that fits when the token has none). It must fit the algorithm (`jwkFitsAlg`): `RSA` for RS*/PS*, `EC` on the algorithm's curve, `OKP` on Ed25519 or Ed448 for `EdDSA` and on Ed25519 for `Ed25519`, an `AKP` key whose `alg` names the algorithm. A key with `use` other than `sig`, or an `alg` other than the token's, is skipped. RSA under 2048 bits is refused.
- **Refused.** A token with no `alg`, `none`, `HS256`/`HS384`/`HS512` (a Security Event Token is never verified with a shared secret), any other name not in the table (including the RFC 9864 names `Ed448`, `ESP256`, `ESP384`, `ESP512`), a `crit` header, SHA-1 XML methods and digests (`rsa-sha1`), and any canonicalization or Transform other than enveloped-signature, Canonical XML 1.0 and Exclusive XML Canonicalization (with or without comments).
- **Canonicalization.** When a Reference lists no canonicalization Transform (only enveloped-signature, or none), the reference is serialized with inclusive Canonical XML 1.0, as XML Signature section 4.4.3.2 requires. Exclusive canonicalization is never assumed.
- **rcbj/iya-sts#2692.** Until it is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested, and in WS-Federation the assertion is always nested in the RSTR. iya-sts omits the exclusive-c14n Transform on its ECDSA signatures, so the inclusive form carries the enclosing namespaces. ECDSA-signed iya-sts tokens therefore do not verify with this relying party yet; RSA and post-quantum ones do. This library follows XML Signature and does not work around it.
- **Runtime.** Go 1.27 or later (`go.mod`; the images use `golang:1.27`). RSA, ECDSA on the NIST curves, Ed25519 and ML-DSA (`crypto/mldsa`) are Go's standard library. Ed448 and SLH-DSA come from [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) v1.6.5 (BSD-3-Clause) and secp256k1 from [`github.com/decred/dcrd/dcrec/secp256k1/v4`](https://github.com/decred/dcrd) v4.4.1 (ISC); the standard library has neither. JWS verification goes through [`github.com/lestrrat-go/jwx/v4`](https://github.com/lestrrat-go/jwx) v4.9.0 (MIT; ES256K through [`github.com/jwx-go/es256k/v4`](https://github.com/jwx-go/es256k) v4.0.4), XML Signature and canonicalization through [`github.com/russellhaering/goxmldsig`](https://github.com/russellhaering/goxmldsig) v1.6.2 (Apache-2.0), and XML Encryption's RSA-OAEP and content ciphers through [`github.com/crewjam/saml/xmlenc`](https://github.com/crewjam/saml) v0.6.5 (BSD-2-Clause), as the Provider column says.
- **Interop.** `wsfed/testdata/sig-interop` holds vectors produced by iya-sts's own signer (data only). `wsfed/sig_vectors_internal_test.go` runs every one through the Security Event Token receiver or the XML signature check, and fails if an algorithm on either allow-list has no vector that verifies.

### Signed by the library

WS-Federation itself signs nothing here. The sign-in request (`wa=wsignin1.0`, `RelyingParty.Login`) and the sign-out request (`wa=wsignout1.0`, `RelyingParty.Logout`) are plain query strings, as passive WS-Federation defines them, and the relying-party metadata (`WriteRPMetadata`) is written unsigned. The relying party's `privateKey` is used to decrypt (below), not to sign. What the library does sign:

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| An enveloped XML signature from the exported helper `SignEnveloped` (`wsfed/signature.go`), made by goxmldsig. No sign-in, sign-out or metadata path calls it; the stub identity provider (`stubidp`) uses it. | SignatureMethod `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (RSASSA-PKCS1-v1_5, SHA-256) only; DigestMethod `http://www.w3.org/2001/04/xmlenc#sha256`; CanonicalizationMethod and Reference Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` + `http://www.w3.org/2001/10/xml-exc-c14n#`; the certificate in `KeyInfo/X509Data` | the only one | An `*rsa.PrivateKey` the caller passes; no size check | Not configurable |
| The self-signed certificate from `wsfed-caep generate-keys` and the exported `CreateSelfSignedKeyPair` (`wsfed/x509util.go`) | `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`) | the only one | A new RSA key: 3072 bits by default; the CLI takes `--bits` 2048, 3072 or 4096, and the function refuses fewer than 2048 bits | `--bits` (CLI) or the `bits` argument |
| The embedded PEP's RFC 7523 self-assertion and its DPoP proofs (build tag `iyapep` only), signed by the [`iya-pep-go`](https://github.com/rcbj/iya-pep-go) dependency, not by this module | `ES256` for an EC P-256 `pep.assertionKey`, `RS256` for an RSA one | follows the key | EC P-256, or RSA of 2048 bits or more | `pep.assertionKey` ([docs/remote-pep.md](docs/remote-pep.md)) |

The Shared Signals receiver's mutual-TLS client identity (`ssf.clientCertificate`/`ssf.clientKey`, else `certificate`/`privateKey`) signs only inside the TLS handshake, which Go's `crypto/tls` does.

## Encryption algorithms

**Provider.** RSA-OAEP key transport (both URIs) and the AES-GCM and AES-CBC content ciphers are [`github.com/crewjam/saml/xmlenc`](https://github.com/crewjam/saml) v0.6.5 (`standard`); ECDH-ES with ConcatKDF and AES key wrap, and ML-KEM with HKDF, are this library's (`iya`: xmlenc v0.6.5 has neither), chosen on the EncryptedKey's method before xmlenc is called (`xmlProviders`, `wsfed/xmlprovider.go`). The library reads and checks every algorithm and parameter first and hands xmlenc only what it accepted, so what decrypts and what is refused, and the one error, are the same for both.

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

RSA-OAEP and AES are crewjam/saml's xmlenc (on Go's standard library); ECDH, ML-KEM-768/1024 and HKDF are Go's standard library; ML-KEM-512 is `github.com/cloudflare/circl` (already a dependency); no build tag gates it.

**Other cryptography.** Sign-in request ids (the `id` in `wctx`): 20 octets from `crypto/rand`, hex. Replay cache (`MemoryReplayCache`): assertion ids kept verbatim, not hashed. `generate-keys`: the subject and authority key identifiers are the SHA-1 of the PKCS#1 public key (an identifier, not a security function); certificate serials are 16 octets from `crypto/rand`. With `iyapep`, the PEP's key is compared with `privateKey` and the receiver's TLS key by RFC 7638 thumbprint (SHA-256). No PKCE, no session cookie and no state MAC: the session is the application's.

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"math/big"
	"regexp"
	"strings"
)

type jwsAlg struct {
	hash  crypto.Hash
	kty   string
	pss   bool
	p1363 bool
	name  string
}

var jwsAlgs = map[string]jwsAlg{
	"RS256":   {crypto.SHA256, "RSA", false, false, "sha256"},
	"RS384":   {crypto.SHA384, "RSA", false, false, "sha384"},
	"RS512":   {crypto.SHA512, "RSA", false, false, "sha512"},
	"PS256":   {crypto.SHA256, "RSA", true, false, "sha256"},
	"PS384":   {crypto.SHA384, "RSA", true, false, "sha384"},
	"PS512":   {crypto.SHA512, "RSA", true, false, "sha512"},
	"ES256":   {crypto.SHA256, "EC", false, true, "sha256"},
	"ES384":   {crypto.SHA384, "EC", false, true, "sha384"},
	"ES512":   {crypto.SHA512, "EC", false, true, "sha512"},
	"ES256K":  {crypto.SHA256, "EC", false, true, "sha256"},
	"EdDSA":   {0, "OKP", false, false, ""},
	"Ed25519": {0, "OKP", false, false, ""},
}

// pqJWSAlgs are verified with an AKP key (RFC 9964): ML-DSA (FIPS 204),
// SLH-DSA (FIPS 205) and composite ML-DSA (draft-ietf-jose-pq-composite-sigs).
var pqJWSAlgs = []string{
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
	"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
}

func init() {
	for _, alg := range pqJWSAlgs {
		jwsAlgs[alg] = jwsAlg{0, "AKP", false, false, ""}
	}
}

var supportedJWSAlgs = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
	"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
}

// minRSABits is the smallest RSA modulus a signature is accepted from.
const minRSABits = 2048

var curveAlg = map[elliptic.Curve]string{elliptic.P256(): "ES256", elliptic.P384(): "ES384", elliptic.P521(): "ES512"}

var b64urlRe = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

func b64url(value, what string) ([]byte, error) {
	if !b64urlRe.MatchString(value) {
		return nil, fail("signature", "the SET's "+what+" is not base64url")
	}
	out, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, failCause("signature", "the SET's "+what+" is not base64url", err)
	}
	return out, nil
}

func b64int(value string) (*big.Int, error) {
	raw, err := b64url(value, "key")
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(raw), nil
}

func hashFor(id crypto.Hash) hash.Hash {
	switch id {
	case crypto.SHA384:
		return sha512.New384()
	case crypto.SHA512:
		return sha512.New()
	default:
		return sha256.New()
	}
}

func keyFor(jwk map[string]any) (any, error) {
	kty := stringOf(jwk["kty"])
	defer func() {}()
	switch kty {
	case "RSA":
		n, err := b64int(stringOf(jwk["n"]))
		if err != nil {
			return nil, err
		}
		e, err := b64int(stringOf(jwk["e"]))
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "EC":
		x, err := b64int(stringOf(jwk["x"]))
		if err != nil {
			return nil, err
		}
		y, err := b64int(stringOf(jwk["y"]))
		if err != nil {
			return nil, err
		}
		var curve elliptic.Curve
		switch stringOf(jwk["crv"]) {
		case "secp256k1":
			xb, _ := b64url(stringOf(jwk["x"]), "key")
			yb, _ := b64url(stringOf(jwk["y"]), "key")
			key, err := secp256k1FromXY(xb, yb)
			if err != nil {
				return nil, failCause("signature", "the transmitter's key "+stringOf(jwk["kid"])+" cannot be read: "+err.Error(), err)
			}
			return key, nil
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fail("signature", "the transmitter's key "+stringOf(jwk["kid"])+" cannot be read: unsupported curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case "OKP":
		raw, err := b64url(stringOf(jwk["x"]), "key")
		if err != nil {
			return nil, err
		}
		switch stringOf(jwk["crv"]) {
		case "Ed25519":
			if len(raw) != ed25519.PublicKeySize {
				return nil, fail("signature", "the transmitter's key "+stringOf(jwk["kid"])+" cannot be read: bad OKP length")
			}
			return ed25519.PublicKey(raw), nil
		case "Ed448":
			key, err := ed448FromX(raw)
			if err != nil {
				return nil, failCause("signature", "the transmitter's key "+stringOf(jwk["kid"])+" cannot be read: "+err.Error(), err)
			}
			return key, nil
		default:
			return nil, fail("signature", "the transmitter's key "+stringOf(jwk["kid"])+" cannot be read: unsupported curve")
		}
	case "AKP":
		key, err := akpFromJWK(jwk)
		if err != nil {
			return nil, failCause("signature", "the transmitter's key "+stringOf(jwk["kid"])+" cannot be read: "+err.Error(), err)
		}
		return key, nil
	default:
		return nil, fail("signature", "the transmitter's key "+stringOf(jwk["kid"])+" cannot be read: unsupported kty "+kty)
	}
}

// VerifyCompactJWS checks a Security Event Token. none and HMAC are refused.
func VerifyCompactJWS(token string, keys []map[string]any) (map[string]any, map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, fail("signature", "the SET is not a compact JWS")
	}
	headerRaw, err := b64url(parts[0], "header")
	if err != nil {
		return nil, nil, err
	}
	payloadRaw, err := b64url(parts[1], "payload")
	if err != nil {
		return nil, nil, err
	}
	var header, payload map[string]any
	if err := json.Unmarshal(headerRaw, &header); err != nil || header == nil {
		return nil, nil, failCause("signature", "the SET's header or payload is not JSON", err)
	}
	if err := json.Unmarshal(payloadRaw, &payload); err != nil || payload == nil {
		return nil, nil, failCause("signature", "the SET's header or payload is not JSON", err)
	}
	alg := stringOf(header["alg"])
	spec, ok := jwsAlgs[alg]
	if !ok {
		shown := alg
		if shown == "" {
			shown = "(no alg)"
		}
		return nil, nil, fail("signature", "the SET is signed with "+shown+", which this receiver does not verify ("+strings.Join(supportedJWSAlgs, ", ")+")")
	}
	if _, crit := header["crit"]; crit {
		return nil, nil, fail("signature", "the SET's header has a crit member this receiver does not understand")
	}
	kid := ""
	if text, ok := header["kid"].(string); ok {
		kid = text
	}
	var candidates []map[string]any
	for _, key := range keys {
		if kid != "" && stringOf(key["kid"]) != kid {
			continue
		}
		// The key type, curve and (for AKP) bound algorithm must fit alg.
		if !jwkFitsAlg(alg, key) {
			continue
		}
		if use := stringOf(key["use"]); use != "" && use != "sig" {
			continue
		}
		if keyAlg := stringOf(key["alg"]); keyAlg != "" && keyAlg != alg {
			continue
		}
		candidates = append(candidates, key)
	}
	if len(candidates) == 0 {
		suffix := ""
		if kid != "" {
			suffix = " with kid " + kid
		}
		return nil, nil, fail("signature", "the transmitter publishes no "+spec.kty+" signing key"+suffix)
	}
	data := []byte(parts[0] + "." + parts[1])
	signature, err := b64url(parts[2], "signature")
	if err != nil {
		return nil, nil, err
	}
	for _, jwk := range candidates {
		key, err := keyFor(jwk)
		if err != nil {
			continue
		}
		if verifyJWS(key, alg, spec, data, signature) {
			return header, payload, nil
		}
	}
	return nil, nil, fail("signature", "the SET's signature does not verify against the transmitter's keys")
}

func verifyJWS(key any, alg string, spec jwsAlg, data, signature []byte) bool {
	switch pub := key.(type) {
	case *rsa.PublicKey:
		if spec.kty != "RSA" || pub.N.BitLen() < minRSABits {
			return false
		}
		h := hashFor(spec.hash)
		h.Write(data)
		digest := h.Sum(nil)
		if spec.pss {
			return rsa.VerifyPSS(pub, spec.hash, digest, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: spec.hash}) == nil
		}
		return rsa.VerifyPKCS1v15(pub, spec.hash, digest, signature) == nil
	case *ecdsa.PublicKey:
		if curveAlg[pub.Curve] != alg {
			return false
		}
		h := hashFor(spec.hash)
		h.Write(data)
		// Fixed-width r || s (RFC 7518 3.4), never DER.
		return verifyECDSARaw(pub, h.Sum(nil), signature)
	case *secp256k1PublicKey:
		return alg == "ES256K" && verifyES256K(pub, data, signature)
	case ed25519.PublicKey:
		return (alg == "EdDSA" || alg == "Ed25519") && ed25519.Verify(pub, data, signature)
	case ed448PublicKey:
		// EdDSA runs the curve the key names (RFC 8037); Ed25519 only Ed25519.
		return alg == "EdDSA" && verifyEd448(pub, data, signature)
	case *akpPublicKey:
		return verifyAKP(pub, alg, data, signature)
	default:
		return false
	}
}

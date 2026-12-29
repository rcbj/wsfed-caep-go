// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// jwsAlg is the key type an algorithm is verified with. Who verifies it is
// jwsProviders (joseprovider.go).
type jwsAlg struct {
	kty string
}

var jwsAlgs = map[string]jwsAlg{
	"RS256":   {"RSA"},
	"RS384":   {"RSA"},
	"RS512":   {"RSA"},
	"PS256":   {"RSA"},
	"PS384":   {"RSA"},
	"PS512":   {"RSA"},
	"ES256":   {"EC"},
	"ES384":   {"EC"},
	"ES512":   {"EC"},
	"ES256K":  {"EC"},
	"EdDSA":   {"OKP"},
	"Ed25519": {"OKP"},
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
		jwsAlgs[alg] = jwsAlg{"AKP"}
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

var b64urlRe = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

func b64url(value, what string) ([]byte, error) {
	if !b64urlRe.MatchString(value) {
		return nil, fail("signature", "the SET's "+what+" is not base64url")
	}
	// Strict: unused trailing bits must be zero, so one token has one
	// encoding.
	out, err := joseDecode(value)
	if err != nil {
		return nil, failCause("signature", "the SET's "+what+" is not base64url", err)
	}
	return out, nil
}

// keyFor reads a transmitter's public JWK for the provider of its algorithm
// (jwsProviders): jwx imports the standard keys (RSA, EC on P-256/384/521,
// OKP Ed25519, AKP ML-DSA); an EC secp256k1 key, an OKP Ed448 key and an AKP
// SLH-DSA or composite key are read here, for the iya verifier.
func keyFor(jwk map[string]any) (any, error) {
	kty := stringOf(jwk["kty"])
	crv := stringOf(jwk["crv"])
	cannot := func(why string, err error) error {
		message := "the transmitter's key " + stringOf(jwk["kid"]) + " cannot be read: " + why
		if err != nil {
			return failCause("signature", message, err)
		}
		return fail("signature", message)
	}
	switch {
	case kty == "OKP" && crv == "Ed448":
		raw, err := b64url(stringOf(jwk["x"]), "key")
		if err != nil {
			return nil, err
		}
		key, err := ed448FromX(raw)
		if err != nil {
			return nil, cannot(err.Error(), err)
		}
		return key, nil
	case kty == "EC" && crv == "secp256k1":
		key, err := joseSecp256k1Key(jwk)
		if err != nil {
			return nil, cannot(err.Error(), err)
		}
		return key, nil
	case kty == "AKP" && jwsProviderOf(stringOf(jwk["alg"]), "") == joseIya:
		key, err := akpFromJWK(jwk)
		if err != nil {
			return nil, cannot(err.Error(), err)
		}
		return key, nil
	case kty == "AKP":
		if _, err := akpFromJWK(jwk); err != nil {
			return nil, cannot(err.Error(), err)
		}
	case kty == "OKP" && crv != "Ed25519",
		kty == "EC" && crv != "P-256" && crv != "P-384" && crv != "P-521" && crv != "secp256k1":
		return nil, cannot("unsupported curve", nil)
	case kty != "RSA" && kty != "EC" && kty != "OKP":
		return nil, cannot("unsupported kty "+kty, nil)
	}
	// The key members are base64url, decoded strictly, before jwx sees them.
	for _, member := range []string{"n", "e", "x", "y"} {
		if text, ok := jwk[member].(string); ok {
			if _, err := b64url(text, "key"); err != nil {
				return nil, err
			}
		}
	}
	key, err := joseStandardKey(jwk, 0)
	if err != nil {
		return nil, cannot(err.Error(), err)
	}
	return key, nil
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
		verified, ok := joseVerifyToken(token, alg, key, minRSABits, data, signature)
		if !ok {
			continue
		}
		if verified != nil {
			// Only what jwx verified is returned.
			var fromJWX map[string]any
			if err := json.Unmarshal(verified, &fromJWX); err != nil || fromJWX == nil {
				continue
			}
			payload = fromJWX
		}
		return header, payload, nil
	}
	return nil, nil, fail("signature", "the SET's signature does not verify against the transmitter's keys")
}

// verifyJWS checks a signature over a JWS signing input with a key from
// keyFor: jwx's verifier for a standard key (RSA of 2048 bits or more),
// sigalgs.go for an iya one.
func verifyJWS(key any, alg string, spec jwsAlg, data, signature []byte) bool {
	switch pub := key.(type) {
	case ed448PublicKey:
		// EdDSA runs the curve the key names (RFC 8037); Ed25519 only Ed25519.
		return alg == "EdDSA" && verifyEd448(pub, data, signature)
	case joseIyaVerifier:
		return pub.VerifyJOSE(alg, data, signature)
	case jwk.Key:
		if pub.KeyType().String() != spec.kty || !joseKeyFits(alg, pub, minRSABits) {
			return false
		}
		algorithm, err := joseAlgorithm(alg)
		if err != nil {
			return false
		}
		verifier, err := jws.VerifierFor(algorithm)
		return err == nil && verifier.Verify(pub, data, signature) == nil
	}
	return false
}

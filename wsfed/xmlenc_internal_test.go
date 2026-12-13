// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// The XML Encryption tests (xmlenc.go is shared with saml2-sp-go).

const nsSaml = "urn:oasis:names:tc:SAML:2.0:assertion"

func xmlKeyFile(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "xml-keys", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type xmlEncVector struct {
	file      string
	Recipient string `json:"recipient"`
	Cipher    string `json:"cipher"`
	CertPEM   string `json:"recipient_certificate_pem"`
	KeyPEM    string `json:"recipient_private_key_pem"`
	Encrypted string `json:"encrypted_xml"`
	Plaintext string `json:"plaintext_xml"`
	Expect    string `json:"expect"`
}

func otherKeyLike(t *testing.T, key *xmlDecryptKey) *xmlDecryptKey {
	t.Helper()
	switch key.kind {
	case "rsa":
		other, err := parseXMLDecryptKey(xmlKeyFile(t, "rsa-3072.key"))
		if err != nil {
			t.Fatal(err)
		}
		return other
	case "ec":
		other, err := parseXMLDecryptKey(xmlKeyFile(t, "ec-p256.key"))
		if err != nil {
			t.Fatal(err)
		}
		return other
	}
	seed := make([]byte, 64)
	_, _ = rand.Read(seed)
	other, err := newMLKEMDecryptKey(key.set, seed)
	if err != nil {
		t.Fatal(err)
	}
	return other
}

// TestXMLEncVectors: every iya-sts EncryptedAssertion vector decrypts to its
// plaintext with its key, its certificate is the key's, and a key of the same
// type that is not the recipient's fails with the one decryption error;
// every accepted key transport has a passing vector.
func TestXMLEncVectors(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "outbound", "xmlenc", "*.json"))
	if len(files) < 7 {
		t.Fatalf("only %d vectors", len(files))
	}
	passed := map[string]bool{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var v xmlEncVector
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		t.Run(filepath.Base(file), func(t *testing.T) {
			key, err := parseXMLDecryptKey(v.KeyPEM)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := loadCert(v.CertPEM)
			if err != nil || !key.matchesCertificate(cert) {
				t.Fatalf("the recipient certificate is not the key's: %v", err)
			}
			doc := etree.NewDocument()
			if err := doc.ReadFromString(v.Encrypted); err != nil {
				t.Fatal(err)
			}
			plain, err := decryptElement(doc.Root(), xmlDecryptOptions{keys: []*xmlDecryptKey{key}})
			if err != nil {
				t.Fatal(err)
			}
			if plain != v.Plaintext {
				t.Fatal("the plaintext differs")
			}
			_, err = decryptElement(doc.Root(), xmlDecryptOptions{keys: []*xmlDecryptKey{otherKeyLike(t, key)}})
			if err == nil || !strings.Contains(err.Error(), errDecryptMessage) {
				t.Fatalf("the wrong key gave %v, not the uniform error", err)
			}
			method := xencAlgorithm(xencChild(xencDescendants(doc.Root(), xencNS, "EncryptedKey")[0], xencNS, "EncryptionMethod"))
			passed[method] = true
			if xencKeyWraps[method] != 0 {
				passed[xencECDHES] = true
			}
		})
	}
	for _, method := range []string{xencRSAOAEP11, xencRSAOAEPMGF1P, xencECDHES, xencMLKEM512, xencMLKEM768, xencMLKEM1024} {
		if !passed[method] {
			t.Errorf("%s is accepted but has no passing vector", method)
		}
	}
}

// encryptedWith builds an EncryptedAssertion around content encrypted with
// cipherURI under an RSA-OAEP-wrapped key.
func encryptedWith(t *testing.T, pub *rsa.PublicKey, plain []byte, cipherURI, transport string, opts *rsa.OAEPOptions, method string, cbcPad []byte) string {
	t.Helper()
	spec := xencCiphers[cipherURI]
	cek := make([]byte, spec.keyLen)
	_, _ = rand.Read(cek)
	block, _ := aes.NewCipher(cek)
	var blob []byte
	if spec.gcm {
		gcm, _ := cipher.NewGCM(block)
		iv := make([]byte, 12)
		_, _ = rand.Read(iv)
		blob = gcm.Seal(iv, iv, plain, nil)
	} else {
		padded := append(append([]byte(nil), plain...), cbcPad...)
		iv := make([]byte, 16)
		_, _ = rand.Read(iv)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
		blob = append(iv, out...)
	}
	wrapped, err := rsa.EncryptOAEPWithOptions(rand.Reader, pub, cek, opts)
	if err != nil {
		t.Fatal(err)
	}
	return `<saml:EncryptedAssertion xmlns:saml="` + nsSaml + `"><xenc:EncryptedData xmlns:xenc="` + xencNS + `" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="` + cipherURI + `"/><ds:KeyInfo xmlns:ds="` + xencDsigNS + `"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="` + transport + `">` + method + `</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>` + base64.StdEncoding.EncodeToString(wrapped) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>` + base64.StdEncoding.EncodeToString(blob) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>`
}

func openTest(t *testing.T, xml string, key *xmlDecryptKey, allowCBC bool) (string, error) {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return decryptElement(doc.Root(), xmlDecryptOptions{keys: []*xmlDecryptKey{key}, allowCBC: allowCBC})
}

// TestOAEPDigestIsIndependentOfTheMGF: rsa-oaep-mgf1p with a SHA-256 digest
// (MGF1 SHA-1), and xmlenc11#rsa-oaep with SHA-256 and MGF1 SHA-1, decrypt.
func TestOAEPDigestIsIndependentOfTheMGF(t *testing.T) {
	key, _ := parseXMLDecryptKey(xmlKeyFile(t, "rsa-3072.key"))
	plain := []byte("<saml:Assertion/>")
	digest := `<ds:DigestMethod xmlns:ds="` + xencDsigNS + `" Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`
	mgf1p := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES256GCM, xencRSAOAEPMGF1P, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA1}, digest, nil)
	if got, err := openTest(t, mgf1p, key, false); err != nil || got != string(plain) {
		t.Fatalf("rsa-oaep-mgf1p with SHA-256: %v", err)
	}
	mixed := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES192GCM, xencRSAOAEP11, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA1}, digest+`<xenc11:MGF xmlns:xenc11="`+xenc11NS+`" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha1"/>`, nil)
	if got, err := openTest(t, mixed, key, false); err != nil || got != string(plain) {
		t.Fatalf("rsa-oaep SHA-256 / MGF1 SHA-1: %v", err)
	}
}

// TestCBCFollowsXMLEncryptionPadding: CBC is refused unless allowed; the
// padding octets before the last are arbitrary; a bad last octet fails with
// the same error as a wrong key (no padding oracle).
func TestCBCFollowsXMLEncryptionPadding(t *testing.T) {
	key, _ := parseXMLDecryptKey(xmlKeyFile(t, "rsa-3072.key"))
	plain := []byte("<saml:Assertion>0123456789</saml:Assertion>") // 43 octets
	oaep := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	arbitrary := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES128CBC, xencRSAOAEPMGF1P, oaep, "", []byte{0x9f, 0x00, 0x41, 0x05, 5})
	if _, err := openTest(t, arbitrary, key, false); err == nil || !strings.Contains(err.Error(), "AES-CBC is refused") {
		t.Fatalf("CBC without the opt-in: %v", err)
	}
	if got, err := openTest(t, arbitrary, key, true); err != nil || got != string(plain) {
		t.Fatalf("arbitrary padding octets: %v %q", err, got)
	}
	bad := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES128CBC, xencRSAOAEPMGF1P, oaep, "", []byte{1, 2, 3, 4, 0})
	_, badErr := openTest(t, bad, key, true)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	stranger, _ := xmlDecryptKeyOf(rsaKey)
	_, wrongErr := openTest(t, arbitrary, stranger, true)
	if badErr == nil || wrongErr == nil || badErr.Error() != wrongErr.Error() {
		t.Fatalf("bad padding %v, wrong key %v: not the same error", badErr, wrongErr)
	}
	if !errors.Is(func() error {
		_, err := xmlDecrypt(mustRoot(t, bad), xmlDecryptOptions{keys: []*xmlDecryptKey{key}, allowCBC: true})
		return err
	}(), errXMLDecrypt) {
		t.Fatal("bad padding is not errXMLDecrypt")
	}
}

func mustRoot(t *testing.T, xml string) *etree.Element {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

// TestDecryptionKeyRefusals: an RSA key under 2048 bits is refused by the
// library (it was refused only by the CLI), as is a certificate for another
// key, and a non-boolean allowCbcDecryption.
func TestDecryptionKeyRefusals(t *testing.T) {
	base := func(extra map[string]any) map[string]any {
		out := map[string]any{"realm": "https://rp.example.test/", "replyUrl": "https://rp.example.test/wsfed", "idpMetadata": "<x/>"}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	_, err := ResolveConfig(base(map[string]any{"privateKey": xmlKeyFile(t, "rsa1024.pem"), "certificate": xmlKeyFile(t, "rsa-3072.crt")}), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "2048") {
		t.Fatalf("RSA-1024: %v", err)
	}
	_, err = ResolveConfig(base(map[string]any{"privateKey": xmlKeyFile(t, "ml-kem-768.key"), "certificate": xmlKeyFile(t, "ml-kem-512.crt")}), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "not for the private key") {
		t.Fatalf("mismatched certificate: %v", err)
	}
	if _, err := ResolveConfig(base(map[string]any{"allowCbcDecryption": "yes"}), t.TempDir()); err == nil {
		t.Fatal("a non-boolean allowCbcDecryption was accepted")
	}
	resolved, err := ResolveConfig(base(map[string]any{"privateKey": xmlKeyFile(t, "ml-kem-768.key"), "certificate": xmlKeyFile(t, "ml-kem-768.crt")}), t.TempDir())
	if err != nil || resolved.PrivateKey != nil || len(resolved.decryption) != 1 || resolved.decryption[0].set != 768 {
		t.Fatalf("an ML-KEM-768 key: %v", err)
	}
}

// TestOAEPErrorsNameNoOtherRuntime: the OAEP refusal names no other runtime
// (it said node:crypto).
func TestOAEPErrorsNameNoOtherRuntime(t *testing.T) {
	key, _ := parseXMLDecryptKey(xmlKeyFile(t, "rsa-3072.key"))
	xml := encryptedWith(t, &key.rsa.PublicKey, []byte("<a/>"), xencAES256GCM, xencRSAOAEP11, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA256}, `<xenc11:MGF xmlns:xenc11="`+xenc11NS+`" Algorithm="urn:unknown"/>`, nil)
	_, err := openTest(t, xml, key, false)
	if err == nil || strings.Contains(err.Error(), "node") || !strings.Contains(err.Error(), "mask generation function") {
		t.Fatalf("%v", err)
	}
}

// TestMetadataPublishesTheEncryptionKeyByType: RSA and ML-KEM certificates
// are published with exactly their methods; EC is not (rcbj/iya-sts#2710);
// CBC is listed only when allowed.
func TestMetadataPublishesTheEncryptionKeyByType(t *testing.T) {
	load := func(name string) string { return xmlKeyFile(t, name+".crt") }
	for _, tc := range []struct {
		cert, want, not string
		allowCBC        bool
	}{
		{"rsa-3072", xencRSAOAEP11, "ml-kem", false},
		{"rsa-3072", xencAES256CBC, "ml-kem", true},
		{"ml-kem-768", xencMLKEM768, "rsa-oaep", false},
		{"ml-kem-1024", xencMLKEM1024, "cbc", false},
	} {
		cert, err := loadCert(load(tc.cert))
		if err != nil {
			t.Fatal(err)
		}
		xml := writeRPMetadata("https://rp.example.test/", "https://rp.example.test/wsfed", cert, tc.allowCBC)
		if !strings.Contains(xml, `use="encryption"`) || !strings.Contains(xml, tc.want) || strings.Contains(xml, tc.not) {
			t.Fatalf("%s: %s", tc.cert, xml)
		}
	}
	ec, _ := loadCert(load("ec-p256"))
	if xml := WriteRPMetadata("https://rp.example.test/", "https://rp.example.test/wsfed", ec); strings.Contains(xml, `use="encryption"`) {
		t.Fatal("an EC encryption certificate was published (iya-sts refuses it until rcbj/iya-sts#2710)")
	}
}

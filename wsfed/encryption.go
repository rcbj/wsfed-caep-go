// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import (
	"errors"

	"github.com/beevik/etree"
)

// errDecryptMessage is the one message for every cryptographic decryption
// failure (wrong key, OAEP, key unwrap, KEM, tag, padding), so no failure
// tells one cause from another.
const errDecryptMessage = "the encrypted element cannot be decrypted with this relying party's key"

// decryptElement decrypts an EncryptedAssertion (or a bare EncryptedData),
// EncryptedID or EncryptedAttribute (xmlenc.go).
func decryptElement(encrypted *etree.Element, opts xmlDecryptOptions) (string, error) {
	plain, err := xmlDecrypt(encrypted, opts)
	if err != nil {
		var refused *xmlDecryptRefusal
		if errors.As(err, &refused) {
			return "", fail("decryption", refused.message)
		}
		return "", fail("decryption", errDecryptMessage)
	}
	return string(plain), nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

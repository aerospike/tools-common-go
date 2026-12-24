package flags

import (
	"encoding/base64"
	"errors"
	"strings"
	"unicode"
)

// maxPathLength is more than any file name that a person would type.
const maxPathLength = 1024

var errNotAPath = errors.New("the value is not the name of a file that can be read" +
	" (to give the contents of the file instead, use b64: or env-b64:)")

// CertFlag defines a Cobra compatible flag for
// retrieving cryptographic certificates.
// This supports various Aerospike certificate configurations.
// examples include...
// --tls-cafile
// --tls-certfile
// --tls-keyfile
type CertFlag []byte

func (flag *CertFlag) Set(val string) error {
	result, err := flagFormatParser(val, flagFormatB64|flagFormatEnvB64|flagFormatFile)
	if err != nil {
		return err
	}

	if result == "" {
		resultBytes, err := readFromFile(val, true)
		if err != nil {
			// The error names the file only if val looks like the name of one.
			if !looksLikePath(val) {
				return errNotAPath
			}

			return err
		}

		result = string(resultBytes)
	}

	*flag = CertFlag(result)

	return nil
}

// looksLikePath is whether val can be shown as the name of a file, rather than
// being the contents of one: PEM, or PEM or DER in base64.
func looksLikePath(val string) bool {
	if len(val) > maxPathLength || strings.Contains(val, "-----BEGIN") || strings.ContainsFunc(val, unicode.IsControl) {
		return false
	}

	// Unpadded and URL-safe base64 are accepted too, since the padding is easily
	// lost when copying.
	text := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(strings.TrimSpace(val), "="))

	data, err := base64.RawStdEncoding.DecodeString(text)
	if err != nil {
		return true
	}

	// DER starts with a sequence, whose length follows.
	const derSequence, minKeyLength = 0x30, 32

	return len(data) < minKeyLength || (data[0] != derSequence && !strings.Contains(string(data), "-----BEGIN"))
}

func (flag *CertFlag) Type() string {
	return "env-b64:<cert>,b64:<cert>,<cert-file-name>"
}

func (flag *CertFlag) String() string {
	return string(*flag)
}

// CertFlag defines a Cobra compatible flag for
// flags that resolve to a list of certificates.
// examples include...
// --tls-capath
type CertPathFlag [][]byte

func (slice *CertPathFlag) Set(val string) error {
	resultBytes, err := readFromPath(val, true)
	if err != nil {
		return err
	}

	*slice = resultBytes

	return nil
}

func (slice *CertPathFlag) Type() string {
	return "<cert-path-name>"
}

func (slice *CertPathFlag) String() string {
	if len(*slice) == 0 {
		return ""
	}

	strList := []string{}

	for _, certBytes := range *slice {
		strList = append(strList, string(certBytes))
	}

	return "[" + strings.Join(strList, ", ") + "]"
}

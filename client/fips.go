package client

import (
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
)

// ErrFIPSMode is wrapped by the errors for options that FIPS 140-3 mode does
// not allow. They are refused before connecting: Go would leave some of them
// out of the handshake without a word, and use others.
var ErrFIPSMode = errors.New("not allowed in FIPS 140-3 mode")

// checkFIPSProtocols refuses a range that starts below TLS 1.2. An unset minimum
// is Go's default, TLS 1.2.
func checkFIPSProtocols(minV TLSProtocol, fipsMode bool) error {
	if fipsMode && minV != 0 && minV < tls.VersionTLS12 {
		return fmt.Errorf("TLS protocols below TLS 1.2 are %w: use TLSv1.2, TLSv1.3 or both", ErrFIPSMode)
	}

	return nil
}

// checkFIPSAuth refuses EXTERNAL_INSECURE, which allows a password to be sent
// without TLS.
func checkFIPSAuth(externalInsecure, fipsMode bool) error {
	if fipsMode && externalInsecure {
		return fmt.Errorf("auth mode EXTERNAL_INSECURE is %w: use EXTERNAL with TLS", ErrFIPSMode)
	}

	return nil
}

// checkFIPSKey refuses an RSA key shorter than minFIPSKeyBits in FIPS 140-3 mode.
func checkFIPSKey(key crypto.PrivateKey, fipsMode bool) error {
	if rsaKey, ok := key.(*rsa.PrivateKey); ok && fipsMode && rsaKey.N.BitLen() < minFIPSKeyBits {
		return fmt.Errorf("a client key of RSA %d is %w: use at least RSA %d", rsaKey.N.BitLen(), ErrFIPSMode, minFIPSKeyBits)
	}

	return nil
}

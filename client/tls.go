package client

import (
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// minFIPSKeyBits is the smallest RSA key that FIPS 186-5 allows to sign with.
const minFIPSKeyBits = 2048

var (
	// ErrNoCACerts is returned if CAs were given, but no certificate is in them.
	ErrNoCACerts = errors.New("no certificate found in tls-cafile or tls-capath")

	errNoKeyPassword = errors.New("the key file is encrypted, and no password for it was given")
)

type TLSProtocol uint16

const (
	VersionTLSDefaultMin = tls.VersionTLS12
	VersionTLSDefaultMax = tls.VersionTLS13
)

func (p TLSProtocol) String() string {
	switch p {
	case tls.VersionTLS10:
		return "TLSV1"
	case tls.VersionTLS11:
		return "TLSV1.1"
	case tls.VersionTLS12:
		return "TLSV1.2"
	case tls.VersionTLS13:
		return "TLSV1.3"
	}

	return ""
}

// TLSConfig is a struct that holds the TLS configuration for the client. It is
// an intermediate type that integrates nicely with our flags.
type TLSConfig struct {
	RootCA                 [][]byte
	Cert                   []byte
	Key                    []byte
	KeyPass                []byte
	TLSProtocolsMinVersion TLSProtocol
	TLSProtocolsMaxVersion TLSProtocol
	// TLSCipherSuites        []uint16 // TODO
}

// NewTLSConfig returns a new TLSConfig that can later be used to create a
// tls.Config that can be passed to a go client. It is a intermediate type that
// integrates nicely with our flags.
func NewTLSConfig(rootCA [][]byte, cert, key, keyPass []byte, minV, maxV TLSProtocol) *TLSConfig {
	return &TLSConfig{
		RootCA:                 rootCA,
		Cert:                   cert,
		Key:                    key,
		KeyPass:                keyPass,
		TLSProtocolsMinVersion: minV,
		TLSProtocolsMaxVersion: maxV,
	}
}

// NewGoTLSConfig returns the tls.Config for tc. The server is verified against
// the CAs of tc and no others, or without any, against the system roots.
func (tc *TLSConfig) NewGoTLSConfig() (*tls.Config, error) {
	if err := checkFIPSProtocols(tc.TLSProtocolsMinVersion, fips140.Enabled()); err != nil {
		return nil, err
	}

	var clientPool []tls.Certificate

	serverPool, err := newCAPool(tc.RootCA)
	if err != nil {
		return nil, err
	}

	if len(tc.Cert) > 0 || len(tc.Key) > 0 {
		clientPool, err = LoadServerCertAndKey(tc.Cert, tc.Key, tc.KeyPass)
		if err != nil {
			return nil, fmt.Errorf("failed to load client authentication certificate and key `%w`", err)
		}
	}

	tlsConfig := &tls.Config{
		Certificates:       clientPool,
		RootCAs:            serverPool,
		InsecureSkipVerify: false,
		MinVersion:         uint16(tc.TLSProtocolsMinVersion),
		MaxVersion:         uint16(tc.TLSProtocolsMaxVersion),
	}

	return tlsConfig, nil
}

// newCAPool returns the CAs to verify the server with. An empty certificate that
// isn't nil stands for a file or a directory that was given and has nothing in it.
func newCAPool(certs [][]byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	given, found := false, false

	for _, cert := range certs {
		given = given || cert != nil
		found = pool.AppendCertsFromPEM(cert) || found
	}

	switch {
	case found:
		return pool, nil
	case given:
		// The system roots don't stand in for CAs that were asked for.
		return nil, ErrNoCACerts
	}

	system, err := x509.SystemCertPool()
	if err != nil {
		return x509.NewCertPool(), nil
	}

	return system, nil
}

// LoadCACerts returns the system roots with certsBytes added to them.
//
// Deprecated: use NewGoTLSConfig, which trusts only the CAs that it is given.
func LoadCACerts(certsBytes [][]byte) *x509.CertPool {
	certificates, err := x509.SystemCertPool()
	if certificates == nil || err != nil {
		certificates = x509.NewCertPool()
	}

	for _, cert := range certsBytes {
		if len(cert) > 0 {
			certificates.AppendCertsFromPEM(cert)
		}
	}

	return certificates
}

// LoadServerCertAndKey reads server certificate and associated key file based on certConfig and keyConfig
// returns parsed server certificate
// if the private key is encrypted, it will be decrypted using key file passphrase
func LoadServerCertAndKey(certFileBytes, keyFileBytes, keyPassBytes []byte) ([]tls.Certificate, error) {
	keyBlock := findKeyBlock(keyFileBytes)
	if keyBlock == nil {
		return nil, fmt.Errorf("failed to decode PEM data for key or certificate")
	}

	keyBlock, err := decryptKeyBlock(keyBlock, keyPassBytes, fips140.Enabled())
	if errors.Is(err, x509.IncorrectPasswordError) && len(keyPassBytes) == 0 {
		err = errNoKeyPassword
	}

	if err != nil {
		return nil, fmt.Errorf("failed to decrypt PEM Block: `%w`", err)
	}

	cert, err := tls.X509KeyPair(certFileBytes, pem.EncodeToMemory(keyBlock))
	if err != nil {
		return nil, fmt.Errorf("failed to add certificate and key to the pool: `%w`", err)
	}

	if err := checkFIPSKey(cert.PrivateKey, fips140.Enabled()); err != nil {
		return nil, err
	}

	return []tls.Certificate{cert}, nil
}

// findKeyBlock returns the first private key in data, or its first block if it
// has none. Other blocks may come first, such as the parameters of an EC key.
func findKeyBlock(data []byte) *pem.Block {
	first, rest := pem.Decode(data)

	for block := first; block != nil; block, rest = pem.Decode(rest) {
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return block
		}
	}

	return first
}

// decryptKeyBlock returns a block that tls.X509KeyPair reads.
func decryptKeyBlock(block *pem.Block, password []byte, fipsMode bool) (*pem.Block, error) {
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		der, err := decryptPKCS8(block.Bytes, password, fipsMode)
		if err != nil {
			return nil, err
		}

		return &pem.Block{Type: "PRIVATE KEY", Bytes: der}, nil
	}

	//nolint:staticcheck // Deprecated as insecure, but people have such keys. Refused in FIPS mode.
	if !x509.IsEncryptedPEMBlock(block) {
		return block, nil
	}

	if fipsMode {
		return nil, fmt.Errorf("a key encrypted in the traditional PEM format, which uses MD5, is %w, but PKCS#8 is: %s",
			ErrFIPSMode, convertKeyHint)
	}

	//nolint:staticcheck // See above.
	der, err := x509.DecryptPEMBlock(block, password)
	if err != nil {
		return nil, err
	}

	return &pem.Block{Type: block.Type, Bytes: der}, nil
}

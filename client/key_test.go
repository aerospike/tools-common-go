package client

import (
	"crypto/ecdsa"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	as "github.com/aerospike/aerospike-client-go/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testKeyPassword = "key-pw"
	externalAuth    = as.AuthModeExternal
)

func readTestKey(t *testing.T, name string) []byte {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", "keys", name))
	require.NoError(t, err)

	return data
}

// requireFIPSMode skips the test unless the process is in the FIPS 140-3 mode
// it is for. `make test-fips` runs the tests in FIPS mode.
func requireFIPSMode(t *testing.T, want bool) {
	t.Helper()

	if fips140.Enabled() != want {
		t.Skipf("for FIPS 140-3 mode %v", want)
	}
}

// Keys that load in every mode.
func TestLoadServerCertAndKeyFormats(t *testing.T) {
	t.Parallel()

	tests := []struct {
		cert, key, password string
	}{
		{"rsa-cert.pem", "rsa-pkcs8-aes256-sha256.pem", testKeyPassword},
		{"rsa-cert.pem", "rsa-pkcs8-aes192-sha512.pem", testKeyPassword},
		{"ec-cert.pem", "ec-pkcs8-aes256-sha384-salt8.pem", testKeyPassword},
		{"ec-cert.pem", "ec-params-then-pkcs8.pem", testKeyPassword},
		{"ec-cert.pem", "ec-pkcs8-plain.pem", ""},
		{"ec-cert.pem", "ec-pkcs8-plain.pem", "not needed"},
	}

	for _, tt := range tests {
		t.Run(tt.key+"/"+tt.password, func(t *testing.T) {
			t.Parallel()

			certs, err := LoadServerCertAndKey(readTestKey(t, tt.cert), readTestKey(t, tt.key), []byte(tt.password))
			require.NoError(t, err)
			require.Len(t, certs, 1)
			assert.NotNil(t, certs[0].PrivateKey)
		})
	}
}

func TestLoadServerCertAndKeyWrongPassword(t *testing.T) {
	t.Parallel()

	keys := []string{"rsa-pkcs8-aes256-sha256.pem"}
	if !fips140.Enabled() {
		keys = append(keys, "rsa-pkcs8-aes128-sha1.pem", "rsa-pkcs8-des3.pem", "rsa-traditional-aes256.pem")
	}

	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			t.Parallel()

			_, err := LoadServerCertAndKey(readTestKey(t, "rsa-cert.pem"), readTestKey(t, key), []byte("wrong"))
			require.ErrorIs(t, err, x509.IncorrectPasswordError)

			_, err = LoadServerCertAndKey(readTestKey(t, "rsa-cert.pem"), readTestKey(t, key), nil)
			require.ErrorIs(t, err, errNoKeyPassword)
		})
	}
}

// A wrong password decrypts to noise, which 1 time in 256 ends in valid padding.
func TestDecryptPKCS8WrongPasswords(t *testing.T) {
	t.Parallel()

	block := findKeyBlock(readTestKey(t, "ec-pkcs8-aes256-sha384-salt8.pem"))
	require.NotNil(t, block)

	for i := range 600 {
		_, err := decryptPKCS8(block.Bytes, []byte{byte(i), byte(i >> 8), 'x'}, false)
		require.ErrorIs(t, err, x509.IncorrectPasswordError)
	}
}

// The error for a key that can't be read names a way out.
func TestLoadServerCertAndKeyUnsupported(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"rsa-pkcs8-scrypt.pem", "rsa-pkcs8-pbes1.pem"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()

			_, err := LoadServerCertAndKey(readTestKey(t, "rsa-cert.pem"), readTestKey(t, key), []byte(testKeyPassword))
			require.ErrorIs(t, err, errKeyEncryption)
			assert.ErrorContains(t, err, "openssl pkcs8 -topk8 -v2 aes-256-cbc")
		})
	}
}

// Keys whose encryption FIPS 140-3 mode does not allow load outside it.
func TestLoadServerCertAndKeyNotApproved(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"rsa-traditional-aes256.pem", "rsa-pkcs8-des3.pem", "rsa-pkcs8-aes128-sha1.pem"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()

			_, err := LoadServerCertAndKey(readTestKey(t, "rsa-cert.pem"), readTestKey(t, key), []byte(testKeyPassword))

			if !fips140.Enabled() {
				require.NoError(t, err)
				return
			}

			require.ErrorIs(t, err, ErrFIPSMode)
			assert.ErrorContains(t, err, "PKCS#8")
			assert.ErrorContains(t, err, "openssl pkcs8 -topk8 -v2 aes-256-cbc")
		})
	}
}

func TestLoadServerCertAndKeyMalformed(t *testing.T) {
	t.Parallel()

	cert := readTestKey(t, "rsa-cert.pem")

	_, err := LoadServerCertAndKey(cert, []byte("not PEM"), nil)
	require.Error(t, err)

	_, err = LoadServerCertAndKey(cert, cert, nil)
	require.Error(t, err, "a certificate instead of a key")

	block := findKeyBlock(readTestKey(t, "rsa-pkcs8-aes256-sha256.pem"))
	require.NotNil(t, block)

	for n := range len(block.Bytes) {
		_, err = decryptPKCS8(block.Bytes[:n], []byte(testKeyPassword), false)
		require.Error(t, err, "cut at %d bytes", n)
	}
}

func TestNewClientPolicyInFIPSMode(t *testing.T) {
	t.Parallel()
	requireFIPSMode(t, true)

	tlsConfig := func(minV, maxV TLSProtocol) *TLSConfig { return NewTLSConfig(nil, nil, nil, nil, minV, maxV) }
	ok := tlsConfig(VersionTLSDefaultMin, VersionTLSDefaultMax)

	tests := map[string]struct {
		config  AerospikeConfig
		wantErr string
	}{
		"default TLS versions": {config: AerospikeConfig{TLS: ok}},
		"unset TLS versions":   {config: AerospikeConfig{TLS: tlsConfig(0, 0)}},
		"TLS 1.3 only":         {config: AerospikeConfig{TLS: tlsConfig(tls.VersionTLS13, tls.VersionTLS13)}},
		"external with TLS":    {config: AerospikeConfig{TLS: ok, AuthMode: externalAuth}},
		"no TLS":               {config: AerospikeConfig{}},
		"TLS from 1.0": {
			config:  AerospikeConfig{TLS: tlsConfig(tls.VersionTLS10, tls.VersionTLS13)},
			wantErr: "TLS 1.2",
		},
		"TLS 1.1 only": {
			config:  AerospikeConfig{TLS: tlsConfig(tls.VersionTLS11, tls.VersionTLS11)},
			wantErr: "TLS 1.2",
		},
		"external without TLS": {
			config:  AerospikeConfig{AuthMode: externalAuth, ExternalInsecure: true},
			wantErr: "EXTERNAL_INSECURE",
		},
		// The option asks for a login that may go without TLS, whether this one would or not.
		"external insecure with TLS": {
			config:  AerospikeConfig{TLS: ok, AuthMode: externalAuth, ExternalInsecure: true},
			wantErr: "EXTERNAL_INSECURE",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := tt.config.NewClientPolicy()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorIs(t, err, ErrFIPSMode)
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// Outside FIPS mode, the same options keep working.
func TestNewClientPolicyOutsideFIPSMode(t *testing.T) {
	t.Parallel()
	requireFIPSMode(t, false)

	policy, err := (&AerospikeConfig{
		TLS:              NewTLSConfig(nil, nil, nil, nil, tls.VersionTLS10, tls.VersionTLS13),
		AuthMode:         externalAuth,
		ExternalInsecure: true,
	}).NewClientPolicy()
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS10), policy.TlsConfig.MinVersion)

	_, err = (&AerospikeConfig{AuthMode: externalAuth, ExternalInsecure: true}).NewClientPolicy()
	require.NoError(t, err)
}

func TestCheckFIPSKey(t *testing.T) {
	t.Parallel()

	rsaKey := func(bits uint) *rsa.PrivateKey {
		return &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), bits-1), E: 65537}}
	}

	require.ErrorIs(t, checkFIPSKey(rsaKey(1024), true), ErrFIPSMode)
	require.ErrorIs(t, checkFIPSKey(rsaKey(2047), true), ErrFIPSMode)
	require.NoError(t, checkFIPSKey(rsaKey(2048), true))
	require.NoError(t, checkFIPSKey(rsaKey(1024), false))
	require.NoError(t, checkFIPSKey(&ecdsa.PrivateKey{}, true))
}

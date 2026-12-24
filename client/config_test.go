package client

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"reflect"
	"testing"

	as "github.com/aerospike/aerospike-client-go/v8"
	"github.com/aerospike/tools-common-go/testutils"
)

func TestAerospikeConfig_NewClientPolicy(t *testing.T) {
	config := &AerospikeConfig{
		User:     "testUser",
		Password: "testPassword",
		AuthMode: as.AuthModeInternal,
	}

	expectedClientPolicy := as.NewClientPolicy()
	expectedClientPolicy.User = config.User
	expectedClientPolicy.Password = config.Password
	expectedClientPolicy.AuthMode = config.AuthMode
	expectedClientPolicy.TlsConfig = nil

	clientPolicy, err := config.NewClientPolicy()
	if err != nil {
		t.Errorf("NewClientPolicy() returned an unexpected error: %v", err)
	}

	if !reflect.DeepEqual(clientPolicy, expectedClientPolicy) {
		t.Errorf(
			"NewClientPolicy() returned incorrect ClientPolicy, got %v, want %v",
			clientPolicy,
			expectedClientPolicy,
		)
	}
}

func TestAerospikeConfig_NewClientPolicyAuthModeNeedsTLS(t *testing.T) {
	for _, mode := range []as.AuthMode{as.AuthModeExternal, as.AuthModePKI} {
		config := &AerospikeConfig{AuthMode: mode}

		_, err := config.NewClientPolicy()
		if err == nil || err.Error() != "TLS is required for external or PKI authentication" {
			t.Fatalf("NewClientPolicy() with auth mode %v error = %v, want the C client's TLS error", mode, err)
		}

		config.TLS = &TLSConfig{}

		policy, err := config.NewClientPolicy()
		if err != nil {
			t.Fatalf("NewClientPolicy() with auth mode %v and TLS returned an unexpected error: %v", mode, err)
		}

		if policy.TlsConfig == nil {
			t.Fatalf("NewClientPolicy() with auth mode %v and TLS returned a nil TlsConfig, which dials plain TCP", mode)
		}
	}
}

func TestTLSConfig_NewGoTLSConfigWithoutFiles(t *testing.T) {
	tlsConfig, err := (&TLSConfig{
		TLSProtocolsMinVersion: VersionTLSDefaultMin,
		TLSProtocolsMaxVersion: VersionTLSDefaultMax,
	}).NewGoTLSConfig()
	if err != nil {
		t.Fatalf("NewGoTLSConfig() returned an unexpected error: %v", err)
	}

	if tlsConfig == nil {
		t.Fatal("NewGoTLSConfig() without a CA, cert or key returned nil, want a config with the system roots")
	}

	systemPool, err := x509.SystemCertPool()
	if err == nil && !tlsConfig.RootCAs.Equal(systemPool) {
		t.Errorf("NewGoTLSConfig() RootCAs = %v, want the system roots", tlsConfig.RootCAs)
	}

	if tlsConfig.InsecureSkipVerify || len(tlsConfig.Certificates) != 0 {
		t.Errorf("NewGoTLSConfig() = %+v, want server verification and no client certificate", tlsConfig)
	}

	if tlsConfig.MinVersion != tls.VersionTLS12 || tlsConfig.MaxVersion != tls.VersionTLS13 {
		t.Errorf("NewGoTLSConfig() versions = %x-%x, want TLS 1.2-1.3", tlsConfig.MinVersion, tlsConfig.MaxVersion)
	}
}

func TestAerospikeConfig_NewHosts(t *testing.T) {
	ac := &AerospikeConfig{
		Seeds: HostTLSPortSlice{
			{
				Host:    "localhost",
				Port:    3000,
				TLSName: "example.com",
			},
			{
				Host: "127.0.0.1",
				Port: 4000,
			},
		},
	}

	expectedHosts := []*as.Host{
		{
			Name:    "localhost",
			Port:    3000,
			TLSName: "example.com",
		},
		{
			Name: "127.0.0.1",
			Port: 4000,
		},
	}

	actualHosts := ac.NewHosts()

	if !reflect.DeepEqual(actualHosts, expectedHosts) {
		t.Errorf("NewHosts() returned incorrect hosts, got %v, want %v", actualHosts, expectedHosts)
	}
}

func TestAerospikeConfig_NewTLSConfig(t *testing.T) {
	rootCA, _ := testutils.GenerateCert()
	cert, _ := testutils.GenerateCert()

	config := &AerospikeConfig{
		TLS: &TLSConfig{

			RootCA:                 [][]byte{rootCA},
			Cert:                   cert,
			Key:                    testutils.KeyFileBytes,
			KeyPass:                []byte("fakepassphrase"),
			TLSProtocolsMinVersion: tls.VersionTLS12,
			TLSProtocolsMaxVersion: tls.VersionTLS13,
		},
	}
	expectedServerPool := x509.NewCertPool() // Without the system's CAs.
	expectedServerPool.AppendCertsFromPEM(config.TLS.RootCA[0])
	expectedClientPool, _ := LoadServerCertAndKey(config.TLS.Cert, config.TLS.Key, config.TLS.KeyPass)

	tlsConfig, err := config.TLS.NewGoTLSConfig()
	if err != nil {
		t.Errorf("NewTLSConfig() returned an unexpected error: %v", err)
	}

	if !tlsConfig.RootCAs.Equal(expectedServerPool) {
		t.Errorf(
			"NewTLSConfig() returned incorrect RootCAs, got %v, want %v",
			tlsConfig.RootCAs,
			expectedServerPool,
		)
	}

	if !reflect.DeepEqual(tlsConfig.Certificates, expectedClientPool) {
		t.Errorf(
			"NewTLSConfig() returned incorrect Certificates, got %v, want %v",
			tlsConfig.Certificates, expectedClientPool,
		)
	}

	if tlsConfig.InsecureSkipVerify {
		t.Errorf("NewTLSConfig() should have InsecureSkipVerify set to false")
	}

	if tlsConfig.MinVersion != uint16(config.TLS.TLSProtocolsMinVersion) {
		t.Errorf(
			"NewTLSConfig() returned incorrect MinVersion, got %v, want %v",
			tlsConfig.MinVersion,
			config.TLS.TLSProtocolsMinVersion,
		)
	}

	if tlsConfig.MaxVersion != uint16(config.TLS.TLSProtocolsMaxVersion) {
		t.Errorf(
			"NewTLSConfig() returned incorrect MaxVersion, got %v, want %v",
			tlsConfig.MaxVersion,
			config.TLS.TLSProtocolsMaxVersion,
		)
	}
}

func TestNewDefaultAerospikeHostConfig(t *testing.T) {
	expectedConfig := &AerospikeConfig{
		Seeds: HostTLSPortSlice{NewDefaultHostTLSPort()},
	}

	actualConfig := NewDefaultAerospikeConfig()

	if !reflect.DeepEqual(actualConfig, expectedConfig) {
		t.Errorf("NewDefaultAerospikeHostConfig() = %v, want %v", actualConfig, expectedConfig)
	}
}

func TestLoadServerCertAndKey(t *testing.T) {
	keyPassBytes := []byte("fakepassphrase")
	certFileBytes, _ := testutils.GenerateCert()
	expectedCert, _ := tls.X509KeyPair(certFileBytes, testutils.KeyFileBytes)

	testCases := []struct {
		name           string
		certFileBytes  []byte
		keyFileBytes   []byte
		keyPassBytes   []byte
		expectedOutput []tls.Certificate
		expectedError  error
	}{
		{
			name:           "ValidCertAndKey",
			certFileBytes:  certFileBytes,
			keyFileBytes:   testutils.KeyFileBytes,
			keyPassBytes:   keyPassBytes,
			expectedOutput: []tls.Certificate{expectedCert},
			expectedError:  nil,
		},
		{
			name:           "InvalidKeyBlock",
			certFileBytes:  certFileBytes,
			keyFileBytes:   []byte("invalidkeyblock"),
			keyPassBytes:   keyPassBytes,
			expectedOutput: nil,
			expectedError:  fmt.Errorf("failed to decode PEM data for key or certificate"),
		},
		{
			name:           "EncryptedKeyBlock",
			certFileBytes:  certFileBytes,
			keyFileBytes:   encryptPEMBlock(testutils.KeyFileBytes, keyPassBytes),
			keyPassBytes:   keyPassBytes,
			expectedOutput: []tls.Certificate{expectedCert},
			expectedError:  nil,
		},
		{
			name:           "InvalidPassphrase",
			certFileBytes:  certFileBytes,
			keyFileBytes:   encryptPEMBlock(testutils.KeyFileBytes, []byte("wrongpassphrase")),
			keyPassBytes:   keyPassBytes,
			expectedOutput: nil,
			expectedError: fmt.Errorf(
				"failed to decrypt PEM Block: `x509: decryption password incorrect`",
			),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			//nolint:staticcheck // The format is what is tested.
			if block, _ := pem.Decode(tc.keyFileBytes); block != nil && x509.IsEncryptedPEMBlock(block) {
				requireFIPSMode(t, false) // TestLoadServerCertAndKeyNotApproved covers FIPS mode.
			}

			actualOutput, actualError := LoadServerCertAndKey(
				tc.certFileBytes,
				tc.keyFileBytes,
				tc.keyPassBytes,
			)

			if !reflect.DeepEqual(actualOutput, tc.expectedOutput) {
				t.Errorf(
					"loadServerCertAndKey() output = %v, want %v",
					actualOutput,
					tc.expectedOutput,
				)
			}

			if !errorsEqual(actualError, tc.expectedError) {
				t.Errorf(
					"loadServerCertAndKey() error = %v, want %v",
					actualError,
					tc.expectedError,
				)
			}
		})
	}
}

// encryptPEMBlock encrypts a PEM block using legacy RFC 1423 format
// TODO: Replace with PKCS#8 encryption for better security:
//   - Use x509.MarshalPKCS8PrivateKey() to convert key to PKCS#8 format
//   - Use pkcs8.ConvertPrivateKeyToPKCS8() for format conversion
//   - Use appropriate authenticated encryption (AES-GCM, ChaCha20-Poly1305)
func encryptPEMBlock(keyFileBytes, keyPassBytes []byte) []byte {
	block, _ := pem.Decode(keyFileBytes)

	// TODO: Replace with modern PKCS#8 encryption when legacy support is no longer required
	// This uses deprecated RFC 1423 encryption which is vulnerable to padding oracle attacks
	encryptedBlock, _ := x509.EncryptPEMBlock( //nolint:staticcheck // Legacy PEM encryption - replace with PKCS#8
		rand.Reader,
		block.Type,
		block.Bytes,
		keyPassBytes,
		x509.PEMCipherAES256,
	)

	return pem.EncodeToMemory(encryptedBlock)
}

func errorsEqual(err1, err2 error) bool {
	if err1 == nil && err2 == nil {
		return true
	}

	if err1 == nil || err2 == nil {
		return false
	}

	return err1.Error() == err2.Error()
}

func TestLoadCACerts(t *testing.T) {
	cert, err := testutils.GenerateCert()
	if err != nil {
		t.Fatal(err)
	}

	expectedPool, _ := x509.SystemCertPool()
	expectedPool.AppendCertsFromPEM(cert)

	testCases := []struct {
		name           string
		certsBytes     [][]byte
		expectedOutput *x509.CertPool
	}{
		{
			name:           "ValidCerts",
			certsBytes:     [][]byte{cert},
			expectedOutput: expectedPool,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actualOutput := LoadCACerts(tc.certsBytes)

			if !actualOutput.Equal(tc.expectedOutput) {
				t.Errorf("loadCACerts() output = %v, want %v", actualOutput, tc.expectedOutput)
			}
		})
	}
}

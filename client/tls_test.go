package client

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/aerospike/tools-common-go/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSProtocol_String(t *testing.T) {
	tests := []struct {
		protocol TLSProtocol
		expected string
	}{
		{TLSProtocol(tls.VersionTLS10), "TLSV1"},
		{TLSProtocol(tls.VersionTLS11), "TLSV1.1"},
		{TLSProtocol(tls.VersionTLS12), "TLSV1.2"},
		{TLSProtocol(tls.VersionTLS13), "TLSV1.3"},
	}

	for _, test := range tests {
		result := test.protocol.String()
		if result != test.expected {
			t.Errorf("Expected TLSProtocol.String() to return '%s', but got '%s'", test.expected, result)
		}
	}
}

const (
	handshakeTimeout   = 5 * time.Second
	errProtocolVersion = "protocol version not supported"
)

// handshakeCase is a client range, a server range, and the version the client
// should negotiate or the error it should get.
type handshakeCase struct {
	name          string
	giveClientMin TLSProtocol
	giveClientMax TLSProtocol
	giveServerMin uint16
	giveServerMax uint16
	want          uint16
	wantErr       string
}

// TestNewGoTLSConfigHandshake checks the version negotiated between a client
// built from TLSConfig and servers that offer different TLS versions.
func TestNewGoTLSConfigHandshake(t *testing.T) {
	t.Parallel()

	runHandshakeCases(t, []handshakeCase{
		{
			name:          "default uses TLS 1.3 when the server offers it",
			giveClientMin: VersionTLSDefaultMin,
			giveClientMax: VersionTLSDefaultMax,
			giveServerMin: tls.VersionTLS12,
			giveServerMax: tls.VersionTLS13,
			want:          tls.VersionTLS13,
		},
		{
			name:          "default connects to a TLS 1.3 only server",
			giveClientMin: VersionTLSDefaultMin,
			giveClientMax: VersionTLSDefaultMax,
			giveServerMin: tls.VersionTLS13,
			giveServerMax: tls.VersionTLS13,
			want:          tls.VersionTLS13,
		},
		{
			name:          "default falls back to TLS 1.2",
			giveClientMin: VersionTLSDefaultMin,
			giveClientMax: VersionTLSDefaultMax,
			giveServerMin: tls.VersionTLS12,
			giveServerMax: tls.VersionTLS12,
			want:          tls.VersionTLS12,
		},
		{
			name:          "default refuses a server without TLS 1.2 or 1.3",
			giveClientMin: VersionTLSDefaultMin,
			giveClientMax: VersionTLSDefaultMax,
			giveServerMin: tls.VersionTLS10,
			giveServerMax: tls.VersionTLS11,
			wantErr:       errProtocolVersion,
		},
		{
			name:          "pinning TLS 1.2 stays on TLS 1.2 against a TLS 1.3 server",
			giveClientMin: tls.VersionTLS12,
			giveClientMax: tls.VersionTLS12,
			giveServerMin: tls.VersionTLS12,
			giveServerMax: tls.VersionTLS13,
			want:          tls.VersionTLS12,
		},
		{
			name:          "requiring TLS 1.3 fails against a TLS 1.2 server",
			giveClientMin: tls.VersionTLS13,
			giveClientMax: tls.VersionTLS13,
			giveServerMin: tls.VersionTLS12,
			giveServerMax: tls.VersionTLS12,
			wantErr:       errProtocolVersion,
		},
	})
}

// TestNewGoTLSConfigHandshakeLegacy checks that the full range still reaches
// servers that offer only TLS 1.0 or 1.1. FIPS 140 mode allows only TLS 1.2
// and 1.3, so the test is skipped there.
func TestNewGoTLSConfigHandshakeLegacy(t *testing.T) {
	t.Parallel()

	if fips140.Enabled() {
		t.Skip("TLS 1.0 and 1.1 are not available in FIPS 140 mode")
	}

	runHandshakeCases(t, []handshakeCase{
		{
			name:          "full range reaches a TLS 1.0 only server",
			giveClientMin: tls.VersionTLS10,
			giveClientMax: tls.VersionTLS13,
			giveServerMin: tls.VersionTLS10,
			giveServerMax: tls.VersionTLS10,
			want:          tls.VersionTLS10,
		},
		{
			name:          "full range reaches a TLS 1.1 only server",
			giveClientMin: tls.VersionTLS10,
			giveClientMax: tls.VersionTLS13,
			giveServerMin: tls.VersionTLS11,
			giveServerMax: tls.VersionTLS11,
			want:          tls.VersionTLS11,
		},
	})
}

// runHandshakeCases runs each case as a parallel subtest against a server
// using a freshly generated certificate.
func runHandshakeCases(t *testing.T, tests []handshakeCase) {
	t.Helper()

	certPEM, err := testutils.GenerateCert()
	require.NoError(t, err)

	serverCert, err := tls.X509KeyPair(certPEM, testutils.KeyFileBytes)
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			clientCfg, err := NewTLSConfig(
				[][]byte{certPEM}, nil, nil, nil, tt.giveClientMin, tt.giveClientMax,
			).NewGoTLSConfig()
			require.NoError(t, err)

			clientCfg.ServerName = "127.0.0.1"

			serverCfg := &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				MinVersion:   tt.giveServerMin,
				MaxVersion:   tt.giveServerMax,
			}

			got, err := handshake(t, clientCfg, serverCfg)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tls.VersionName(tt.want), tls.VersionName(got))
		})
	}
}

// handshake runs a TLS handshake over an in-memory connection and returns the
// version the client negotiated. A stalled handshake fails after
// handshakeTimeout instead of hanging until the test binary times out.
func handshake(t *testing.T, clientCfg, serverCfg *tls.Config) (uint16, error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), handshakeTimeout)
	defer cancel()

	clientConn, serverConn := net.Pipe()
	tlsClient := tls.Client(clientConn, clientCfg)
	tlsServer := tls.Server(serverConn, serverCfg)

	var (
		wg        sync.WaitGroup
		serverErr error
	)

	wg.Go(func() {
		serverErr = tlsServer.HandshakeContext(ctx)
		// Unblock the client if the server rejects the handshake.
		_ = serverConn.Close()
	})

	clientErr := tlsClient.HandshakeContext(ctx)
	_ = clientConn.Close()

	wg.Wait()

	if err := errors.Join(clientErr, serverErr); err != nil {
		return 0, err
	}

	return tlsClient.ConnectionState().Version, nil
}

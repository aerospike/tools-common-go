package secretagent

import (
	"crypto/tls"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewClientDefaults(t *testing.T) {
	t.Parallel()

	c, err := NewClient(Config{})
	require.NoError(t, err)
	require.Equal(t, ConnectionTypeTCP, c.connectionType)
	require.Equal(t, "127.0.0.1:3005", c.address)
	require.Equal(t, DefaultTimeout, c.timeout)
	require.Nil(t, c.tlsConfig)
	require.False(t, c.base64)
}

func TestNewClientCopiesTLSConfig(t *testing.T) {
	t.Parallel()

	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "agent"}

	c, err := NewClient(Config{TLS: cfg})
	require.NoError(t, err)

	cfg.ServerName = "changed"

	require.Equal(t, "agent", c.tlsConfig.ServerName)
}

func TestExchangeSendFailure(t *testing.T) {
	t.Parallel()

	conn, peer := net.Pipe()
	require.NoError(t, peer.Close())

	t.Cleanup(func() { _ = conn.Close() })

	_, err := exchange(conn, Ref{Resource: "res", Key: "key"})
	require.ErrorIs(t, err, ErrRequestFailed)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.NotErrorIs(t, err, ErrInvalidConfig)
	require.ErrorContains(t, err, "send request for secrets:res:key")
}

func TestCheckFIPS(t *testing.T) {
	t.Parallel()

	for _, address := range []string{"127.0.0.1:3005", "127.1.2.3:3005", "[::1]:3005", "localhost:3005"} {
		require.NoError(t, checkFIPS(address, nil, true), address)
	}

	for _, address := range []string{"10.0.0.5:3005", "agent.example.com:3005", "[2001:db8::5]:3005", "agent"} {
		require.ErrorIs(t, checkFIPS(address, nil, true), ErrFIPSMode, address)
		require.NoError(t, checkFIPS(address, &tls.Config{}, true), address)
		require.NoError(t, checkFIPS(address, nil, false), address)
	}
}

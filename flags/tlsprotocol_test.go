package flags

import (
	"crypto/tls"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

const (
	protocolsAll     = "all"
	protocolsDefault = "+TLSv1.2 +TLSv1.3"
	protocolsTLS13   = "TLSv1.3"
	protocolsGap     = "all -TLSv1.2"
	protocolsGapLow  = "TLSv1 +TLSv1.2"
	protocolsGapTwo  = "TLSv1 +TLSv1.3"
	protocolsNone    = "-all"
	protocolsUnknown = "TLSv1.4"

	errGap         = "leave a gap"
	errNoProtocols = "no TLS protocols enabled"
)

type TLSModeTestSuite struct {
	suite.Suite
}

func (s *FlagsTestSuite) TestTLSProtocolsFlag() {
	testCases := []struct {
		give    string
		want    TLSProtocolsFlag
		wantErr string
	}{
		{
			give: "",
			want: NewDefaultTLSProtocolsFlag(),
		},
		{
			give: "  ",
			want: NewDefaultTLSProtocolsFlag(),
		},
		{
			give: protocolsAll,
			want: TLSProtocolsFlag{Min: tls.VersionTLS10, Max: tls.VersionTLS13},
		},
		{
			give: "all -TLSv1",
			want: TLSProtocolsFlag{Min: tls.VersionTLS11, Max: tls.VersionTLS13},
		},
		{
			give: "all -TLSv1.3",
			want: TLSProtocolsFlag{Min: tls.VersionTLS10, Max: tls.VersionTLS12},
		},
		{
			give: "+TLSv1",
			want: TLSProtocolsFlag{Min: tls.VersionTLS10, Max: tls.VersionTLS10},
		},
		{
			give: "+TLSv1.1",
			want: TLSProtocolsFlag{Min: tls.VersionTLS11, Max: tls.VersionTLS11},
		},
		{
			give: "+TLSv1.2",
			want: TLSProtocolsFlag{Min: tls.VersionTLS12, Max: tls.VersionTLS12},
		},
		{
			give: "+TLSv1.3",
			want: TLSProtocolsFlag{Min: tls.VersionTLS13, Max: tls.VersionTLS13},
		},
		{
			give: protocolsTLS13,
			want: TLSProtocolsFlag{Min: tls.VersionTLS13, Max: tls.VersionTLS13},
		},
		{
			give: protocolsDefault,
			want: TLSProtocolsFlag{Min: tls.VersionTLS12, Max: tls.VersionTLS13},
		},
		{
			give: "-all +TLSv1.3",
			want: TLSProtocolsFlag{Min: tls.VersionTLS13, Max: tls.VersionTLS13},
		},
		{give: "all -TLSv1.1", wantErr: errGap},
		{give: protocolsGap, wantErr: errGap},
		{give: "TLSv1.1 +TLSv1.3", wantErr: errGap},
		{give: protocolsGapLow, wantErr: errGap},
		{give: protocolsGapTwo, wantErr: errGap},
		{give: protocolsNone, wantErr: errNoProtocols},
		{give: "-TLSv1.2", wantErr: errNoProtocols},
		{give: protocolsUnknown, wantErr: "unknown protocol version"},
		{give: "TLSv1.2 TLSv1.3", wantErr: "overrides already set parameters"},
	}

	for _, tc := range testCases {
		s.Run(tc.give, func() {
			var actual TLSProtocolsFlag

			err := actual.Set(tc.give)

			if tc.wantErr != "" {
				s.ErrorContains(err, tc.wantErr)
				return
			}

			s.NoError(err)
			s.Equal(tc.want, actual)
		})
	}
}

// In order for 'go test' to run this suite, we need to create
// a normal test function and pass our suite to suite.Run
func TestRunTLSModeTestSuite(t *testing.T) {
	suite.Run(t, new(AuthModeTestSuite))
}

// TestTLSProtocolsFlagSetErrorKeepsValue checks that a rejected value leaves
// the flag as it was, so a bad config value cannot half-apply. The starting
// value is neither the default nor a range any of the inputs would produce,
// so a partial write or a reset to the default changes it.
func TestTLSProtocolsFlagSetErrorKeepsValue(t *testing.T) {
	t.Parallel()

	start := TLSProtocolsFlag{Min: tls.VersionTLS11, Max: tls.VersionTLS11}
	tests := []string{protocolsGap, protocolsGapLow, protocolsGapTwo, protocolsNone, protocolsUnknown}

	for _, give := range tests {
		t.Run(give, func(t *testing.T) {
			t.Parallel()

			got := start

			require.Error(t, got.Set(give))
			assert.Equal(t, start, got)
		})
	}
}

func TestTLSProtocolsFlagString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		give TLSProtocolsFlag
		want string
	}{
		{
			name: "default",
			give: NewDefaultTLSProtocolsFlag(),
			want: protocolsDefault,
		},
		{
			name: protocolsAll,
			give: TLSProtocolsFlag{Min: tls.VersionTLS10, Max: tls.VersionTLS13},
			want: protocolsAll,
		},
		{
			name: "single version",
			give: TLSProtocolsFlag{Min: tls.VersionTLS13, Max: tls.VersionTLS13},
			want: protocolsTLS13,
		},
		{
			name: "range without the highest version",
			give: TLSProtocolsFlag{Min: tls.VersionTLS10, Max: tls.VersionTLS12},
			want: "+TLSv1 +TLSv1.1 +TLSv1.2",
		},
		{
			name: "range without the lowest version",
			give: TLSProtocolsFlag{Min: tls.VersionTLS11, Max: tls.VersionTLS13},
			want: "+TLSv1.1 +TLSv1.2 +TLSv1.3",
		},
		{
			name: "zero value",
			give: TLSProtocolsFlag{},
			want: "",
		},
		{
			name: "inverted range",
			give: TLSProtocolsFlag{Min: tls.VersionTLS13, Max: tls.VersionTLS10},
			want: "",
		},
		{
			name: "unknown min",
			give: TLSProtocolsFlag{Min: 0, Max: tls.VersionTLS13},
			want: "",
		},
		{
			name: "unknown max",
			give: TLSProtocolsFlag{Min: tls.VersionTLS12, Max: 0xFFFF},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, tt.give.String())
		})
	}
}

// TestTLSProtocolsFlagRoundTrip checks that String returns a value Set parses
// back to the same range, so a printed default can be passed to the flag.
func TestTLSProtocolsFlagRoundTrip(t *testing.T) {
	t.Parallel()

	for i, minV := range tlsVersions {
		for _, maxV := range tlsVersions[i:] {
			give := TLSProtocolsFlag{Min: minV, Max: maxV}

			t.Run(give.String(), func(t *testing.T) {
				t.Parallel()

				var got TLSProtocolsFlag

				require.NoError(t, got.Set(give.String()))
				assert.Equal(t, give, got)
			})
		}
	}
}

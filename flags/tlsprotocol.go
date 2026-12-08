package flags

import (
	"crypto/tls"
	"fmt"
	"math/bits"
	"slices"
	"strings"

	"github.com/aerospike/tools-common-go/client"
)

// tlsVersions lists the versions --tls-protocols can enable, lowest first. Bit
// i of the mask built by Set stands for tlsVersions[i].
var tlsVersions = []client.TLSProtocol{
	tls.VersionTLS10,
	tls.VersionTLS11,
	tls.VersionTLS12,
	tls.VersionTLS13,
}

// TLSProtocolsFlag defines a Cobra compatible flag
// for dealing with tls protocols.
// Example flags include.
// --tls--protocols
type TLSProtocolsFlag struct {
	Min client.TLSProtocol
	Max client.TLSProtocol
}

func NewDefaultTLSProtocolsFlag() TLSProtocolsFlag {
	return TLSProtocolsFlag{
		Min: client.VersionTLSDefaultMin,
		Max: client.VersionTLSDefaultMax,
	}
}

func (flag *TLSProtocolsFlag) Set(val string) error {
	if strings.TrimSpace(val) == "" {
		*flag = NewDefaultTLSProtocolsFlag()
		return nil
	}

	tlsV1 := uint8(1 << 0)
	tlsV1_1 := uint8(1 << 1)
	tlsV1_2 := uint8(1 << 2)
	tlsV1_3 := uint8(1 << 3)
	tlsAll := tlsV1 | tlsV1_1 | tlsV1_2 | tlsV1_3
	tokens := strings.Fields(val)
	protocols := uint8(0)

	for _, tok := range tokens {
		var (
			sign    byte
			current uint8
		)

		if tok[0] == '+' || tok[0] == '-' {
			sign = tok[0]
			tok = tok[1:]
		}

		switch tok {
		case "SSLv2":
			return fmt.Errorf("SSLv2 not supported (RFC 6176)")
		case "SSLv3":
			return fmt.Errorf("SSLv3 not supported")
		case "TLSv1":
			current |= tlsV1
		case "TLSv1.1":
			current |= tlsV1_1
		case "TLSv1.2":
			current |= tlsV1_2
		case "TLSv1.3":
			current |= tlsV1_3
		case "all":
			current |= tlsAll
		default:
			return fmt.Errorf("unknown protocol version %s", tok)
		}

		switch sign {
		case '+':
			protocols |= current
		case '-':
			protocols &= ^current
		default:
			if protocols != 0 {
				return fmt.Errorf("TLS protocol %s overrides already set parameters. Check if a +/- prefix is missing", tok)
			}

			protocols = current
		}
	}

	if protocols == 0 {
		return fmt.Errorf("no TLS protocols enabled by %q, enable a range such as `+TLSv1.2 +TLSv1.3`", val)
	}

	// Go's tls.Config only takes a minimum and a maximum version, so the
	// enabled versions must be contiguous. Shifting out the disabled low
	// versions leaves a run of ones only when there is no gap.
	low := bits.TrailingZeros8(protocols)
	high := bits.Len8(protocols) - 1

	if shifted := protocols >> low; shifted&(shifted+1) != 0 {
		return fmt.Errorf("TLS protocols %q leave a gap, use a contiguous range such as `+TLSv1.2 +TLSv1.3`", val)
	}

	flag.Min = tlsVersions[low]
	flag.Max = tlsVersions[high]

	return nil
}

func (flag *TLSProtocolsFlag) Type() string {
	return "\"[[+][-]all] [[+][-]TLSv1] [[+][-]TLSv1.1] [[+][-]TLSv1.2] [[+][-]TLSv1.3]\""
}

// String returns the range in the form Set accepts, or "" when Min or Max is
// not a version in tlsVersions or Min is above Max.
func (flag *TLSProtocolsFlag) String() string {
	low := slices.Index(tlsVersions, flag.Min)
	high := slices.Index(tlsVersions, flag.Max)

	if low < 0 || high < low {
		return ""
	}

	switch {
	case low == high:
		return protocolName(flag.Min)
	case low == 0 && high == len(tlsVersions)-1:
		return "all"
	}

	protocols := make([]string, 0, high-low+1)

	for _, p := range tlsVersions[low : high+1] {
		protocols = append(protocols, "+"+protocolName(p))
	}

	return strings.Join(protocols, " ")
}

// protocolName returns the name of p as the --tls-protocols flag spells it.
func protocolName(p client.TLSProtocol) string {
	return strings.Replace(p.String(), "V", "v", 1)
}

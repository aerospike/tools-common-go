package flags

import (
	"errors"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

func TestWithoutValue(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		arg, want string
	}{
		"not the name of a file": {
			"--tls-keyfile=a\nvalue", "invalid value for --tls-keyfile: " + errNotAPath.Error(),
		},
		"not base64": {
			"--password=b64:value!", "invalid value for -P, --password: illegal base64 data at input byte 5",
		},
		"not a number":      {"-pvalue", "invalid value for -p, --port: must be an integer"},
		"not an option":     {"-xvalue", "unknown option: -x"},
		"not a long option": {"--other=value", "unknown flag: --other"},
		"no value":          {"-P", "no value for option: -P"},
		"no value, long":    {"--password", "flag needs an argument: --password"},
		"dashes only":       {"--=value", "an argument that starts with a dash is not an option"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := NewDefaultAerospikeFlags().NewFlagSet(DefaultWrapHelpString).Parse([]string{tc.arg})
			require.Error(t, err)
			require.EqualError(t, WithoutValue(err), tc.want)
		})
	}

	other := errors.New("another error")
	require.Equal(t, other, WithoutValue(other))
	require.NoError(t, WithoutValue(nil))
	require.ErrorIs(t, WithoutValue(pflag.ErrHelp), pflag.ErrHelp)
}

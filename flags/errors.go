package flags

import (
	"errors"
	"fmt"

	"github.com/spf13/pflag"
)

var (
	errInvalidValue  = errors.New("invalid value")
	errUnknownOption = errors.New("unknown option")
	errNeedsValue    = errors.New("no value for option")
	errOptionSyntax  = errors.New("an argument that starts with a dash is not an option")
)

// WithoutValue returns an error that names the option that err is about, and
// leaves out what was given for it. err is what pflag returns when it parses the
// command line, which quotes the value. Any other error is returned as it is.
//
// With cobra, call it in the function that is given to SetFlagErrorFunc.
func WithoutValue(err error) error {
	var (
		invalid  *pflag.InvalidValueError
		notExist *pflag.NotExistError
		required *pflag.ValueRequiredError
		syntax   *pflag.InvalidSyntaxError
	)

	switch {
	case errors.As(err, &invalid):
		name := "--" + invalid.GetFlag().Name
		if shorthand := invalid.GetFlag().Shorthand; shorthand != "" {
			name = "-" + shorthand + ", " + name
		}

		return fmt.Errorf("%w for %s: %w", errInvalidValue, name, errors.Unwrap(invalid))
	// These name the whole argument, as in -Uadmin for an option without -U.
	case errors.As(err, &notExist) && notExist.GetSpecifiedShortnames() != "":
		return fmt.Errorf("%w: -%.1s", errUnknownOption, notExist.GetSpecifiedName())
	case errors.As(err, &required) && required.GetSpecifiedShortnames() != "":
		return fmt.Errorf("%w: -%.1s", errNeedsValue, required.GetSpecifiedName())
	case errors.As(err, &syntax):
		return errOptionSyntax
	default:
		return err
	}
}

package main

import (
	"debug/buildinfo"
	"errors"
	"io"
	"runtime/debug"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/sbom"
)

// writeSBOM writes the SBOM of this binary, or of another one built from the
// same source and version.
func writeSBOM(args []string, stdout io.Writer) error {
	var info *debug.BuildInfo
	switch len(args) {
	case 0:
		var ok bool
		if info, ok = debug.ReadBuildInfo(); !ok {
			return errors.New("the binary has no build information")
		}
	case 1:
		var err error
		if info, err = buildinfo.ReadFile(args[0]); err != nil {
			return err
		}
	default:
		return errors.New("usage: waf sbom [BINARY]")
	}
	return sbom.Write(stdout, info, version, time.Now())
}

package buildinfo

import "fmt"

var Version = "0.1.0-dev"
var Commit = "unknown"

func String() string {
	if Commit == "" || Commit == "unknown" {
		return fmt.Sprintf("SpectraScan Go Engine %s", Version)
	}
	short := Commit
	if len(short) > 12 {
		short = short[:12]
	}
	return fmt.Sprintf("SpectraScan Go Engine %s (commit %s)", Version, short)
}

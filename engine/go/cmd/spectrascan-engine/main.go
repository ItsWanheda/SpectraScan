package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/itswanheda/spectrascan/engine/go/internal/buildinfo"
	"github.com/itswanheda/spectrascan/engine/go/internal/config"
)

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("spectrascan-engine", flag.ContinueOnError)
	flags.SetOutput(stderr)
	version := flags.Bool("version", false, "print engine version")
	check := flags.Bool("check-config", false, "validate configuration and print readiness")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 || (*version && *check) {
		fmt.Fprintln(stderr, "choose --version or --check-config")
		return 2
	}
	if *version {
		fmt.Fprintf(stdout, "SpectraScan Go Engine %s\n", buildinfo.Version)
		return 0
	}
	if *check {
		cfg, err := config.LoadFromEnv(os.LookupEnv)
		if err != nil {
			fmt.Fprintf(stderr, "configuration invalid: %v\n", err)
			return 1
		}
		result := struct {
			Status  string        `json:"status"`
			Version string        `json:"version"`
			Config  config.Config `json:"config"`
		}{Status: "ready", Version: buildinfo.Version, Config: cfg}
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			fmt.Fprintf(stderr, "write readiness result: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintln(stderr, "use --version or --check-config; runtime services are added in later phases")
	return 2
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

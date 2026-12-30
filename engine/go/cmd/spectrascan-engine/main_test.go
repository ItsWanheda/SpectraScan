package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/itswanheda/spectrascan/engine/go/internal/buildinfo"
)

func TestVersionFlagIncludesBuildVersionAndShortCommit(t *testing.T) {
	previousVersion, previousCommit := buildinfo.Version, buildinfo.Commit
	buildinfo.Version = "3.2.1-rc.1"
	buildinfo.Commit = "0123456789abcdef0123456789abcdef01234567"
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit = previousVersion, previousCommit
	})

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	got := strings.TrimSpace(stdout.String())
	want := "SpectraScan Go Engine 3.2.1-rc.1 (commit 0123456789ab)"
	if got != want {
		t.Fatalf("version line=%q, want %q", got, want)
	}
}

func TestVersionFlagKeepsDevelopmentFallbackReadable(t *testing.T) {
	previousVersion, previousCommit := buildinfo.Version, buildinfo.Commit
	buildinfo.Version, buildinfo.Commit = "0.1.0-dev", "unknown"
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit = previousVersion, previousCommit
	})

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	if got, want := strings.TrimSpace(stdout.String()), "SpectraScan Go Engine 0.1.0-dev"; got != want {
		t.Fatalf("version line=%q, want %q", got, want)
	}
}

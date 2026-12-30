package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ProbeStatus string

const (
	ProbeResponded ProbeStatus = "responded"
	ProbeRefused ProbeStatus = "refused"
	ProbeNoResponse ProbeStatus = "no_response"
	ProbeUnavailable ProbeStatus = "unavailable"
)

type ProbeResult struct {
	Status ProbeStatus
	Method string
	Detail string
}

type Prober interface {
	ICMPEcho(context.Context, string, time.Duration) ProbeResult
	TCPConnect(context.Context, string, uint16, time.Duration) ProbeResult
}

type SystemProber struct{}

func (SystemProber) ICMPEcho(ctx context.Context, address string, timeout time.Duration) ProbeResult {
	result := ProbeResult{Status:ProbeNoResponse, Method:"icmp_echo"}
	if ctx == nil || validateProbeTimeout(timeout) != nil { result.Status, result.Detail = ProbeUnavailable, "invalid probe context or timeout"; return result }
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args, err := pingArgs(address, timeout)
	if err != nil { result.Status, result.Detail = ProbeUnavailable, err.Error(); return result }
	path, err := exec.LookPath("ping")
	if err != nil { result.Status, result.Detail = ProbeUnavailable, "ping utility is unavailable"; return result }
	cmd := exec.CommandContext(probeCtx, path, args...)
	output := &boundedBuffer{limit:4096}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Run(); err == nil {
		result.Status = ProbeResponded
		result.Detail = "echo reply received"
	} else if probeCtx.Err() != nil {
		result.Detail = "probe timed out or was cancelled"
	} else {
		result.Detail = "no echo reply was confirmed"
	}
	return result
}

func pingArgs(address string, timeout time.Duration) ([]string, error) {
	if err := validateProbeTimeout(timeout); err != nil { return nil, err }
	if _, err := netipParse(address); err != nil { return nil, err }
	milliseconds := int(timeout / time.Millisecond)
	if milliseconds < 1 { milliseconds = 1 }
	switch runtime.GOOS {
	case "windows":
		return []string{"-n","1","-w",strconv.Itoa(milliseconds),address}, nil
	case "darwin":
		return []string{"-n","-c","1","-W",strconv.Itoa(milliseconds),address}, nil
	case "linux":
		return []string{"-n","-c","1","-W",strconv.FormatFloat(timeout.Seconds(),'f',2,64),address}, nil
	default:
		return nil, fmt.Errorf("ICMP command probe is unsupported on %s", runtime.GOOS)
	}
}

func (SystemProber) TCPConnect(ctx context.Context, address string, port uint16, timeout time.Duration) ProbeResult {
	result := ProbeResult{Status:ProbeNoResponse, Method:"tcp_connect"}
	if ctx == nil || port == 0 || validateProbeTimeout(timeout) != nil { result.Status, result.Detail = ProbeUnavailable, "invalid probe context, port, or timeout"; return result }
	if _, err := netipParse(address); err != nil { result.Detail = err.Error(); return result }
	dialer := net.Dialer{Timeout:timeout}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(int(port))))
	if err == nil {
		_ = connection.Close()
		result.Status, result.Detail = ProbeResponded, "TCP connection established"
		return result
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		result.Status, result.Detail = ProbeRefused, "TCP refusal received from target"
		return result
	}
	result.Detail = "no positive TCP response confirmed"
	return result
}

func netipParse(value string) (string, error) {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" || address.Is4In6() {
		return "", fmt.Errorf("invalid target IP address %q", value)
	}
	return address.String(), nil
}

// boundedBuffer is shared by exec.Cmd stdout/stderr copy goroutines.
type boundedBuffer struct { mu sync.Mutex; data []byte; limit int }
func (b *boundedBuffer) Write(value []byte) (int,error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(value)
	remaining := b.limit-len(b.data)
	if remaining > 0 {
		if len(value)>remaining { value=value[:remaining] }
		b.data=append(b.data,value...)
	}
	return n,nil
}

func IsPositiveTCPResponse(result ProbeResult) bool {
	return result.Status == ProbeResponded || result.Status == ProbeRefused
}

func validateProbeTimeout(timeout time.Duration) error {
	if timeout < 50*time.Millisecond || timeout > 10*time.Second {
		return fmt.Errorf("probe timeout must be between 50ms and 10s")
	}
	return nil
}

func isCommandUnavailable(err error) bool {
	var execErr *exec.Error
	return errors.As(err,&execErr) || strings.Contains(strings.ToLower(err.Error()),"executable file not found")
}

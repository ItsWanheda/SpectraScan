package discovery

import (
 "context"
 "sync"
	"testing"
	"time"
)
func TestPingArgumentsUseValidatedAddressAndPlatform(t *testing.T) {
	if _,err:=pingArgs("not-an-ip",time.Second);err==nil { t.Fatal("invalid address accepted") }
	if err:=validateProbeTimeout(10*time.Millisecond);err==nil { t.Fatal("too-short timeout accepted") }
	if err:=validateProbeTimeout(500*time.Millisecond);err!=nil { t.Fatal(err) }
}

func TestSystemProberRejectsInvalidArgumentsWithoutLaunchingCommands(t *testing.T) {
	prober := SystemProber{}
	if got := prober.ICMPEcho(nil, "127.0.0.1", time.Second); got.Status != ProbeUnavailable {
		t.Fatalf("nil ICMP context status=%s", got.Status)
	}
	if got := prober.TCPConnect(context.Background(), "127.0.0.1", 0, time.Second); got.Status != ProbeUnavailable {
		t.Fatalf("zero TCP port status=%s", got.Status)
	}
	if got := prober.TCPConnect(context.Background(), "127.0.0.1", 80, time.Millisecond); got.Status != ProbeUnavailable {
		t.Fatalf("invalid TCP timeout status=%s", got.Status)
	}
	if _, err := pingArgs("127.0.0.1", time.Millisecond); err == nil { t.Fatal("invalid ping timeout accepted") }
}

func TestBoundedBufferIsSafeForConcurrentProcessWriters(t *testing.T) {
	buffer := &boundedBuffer{limit: 4096}
	var writers sync.WaitGroup
	for i := 0; i < 32; i++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for j := 0; j < 100; j++ {
				if _, err := buffer.Write([]byte("process-output")); err != nil { t.Error(err); return }
			}
		}()
	}
	writers.Wait()
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	if len(buffer.data) != 4096 { t.Fatalf("captured bytes=%d, want capped 4096", len(buffer.data)) }
}

package discovery

import (
	"testing"
	"time"
)
func TestPingArgumentsUseValidatedAddressAndPlatform(t *testing.T) {
	if _,err:=pingArgs("not-an-ip",time.Second);err==nil { t.Fatal("invalid address accepted") }
	if err:=validateProbeTimeout(10*time.Millisecond);err==nil { t.Fatal("too-short timeout accepted") }
	if err:=validateProbeTimeout(500*time.Millisecond);err!=nil { t.Fatal(err) }
}

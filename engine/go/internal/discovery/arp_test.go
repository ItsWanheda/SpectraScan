package discovery

import (
 "context"
 "testing"
 "time"
)

func TestLocalInterfaceForTargetRequiresDirectIPv4Interface(t *testing.T){
 interfaces:=[]InterfaceInfo{
  {Name:"down0",Up:false,Addresses:[]InterfaceAddress{{Prefix:"192.0.2.0/24"}}},
  {Name:"lan0",Up:true,Addresses:[]InterfaceAddress{{Prefix:"192.0.2.0/24"}}},
  {Name:"v6",Up:true,Addresses:[]InterfaceAddress{{Prefix:"2001:db8::/64"}}},
 }
 if got:=localInterfaceForTarget("192.0.2.7",interfaces);got!="lan0"{t.Fatalf("interface=%q",got)}
 if got:=localInterfaceForTarget("198.51.100.7",interfaces);got!=""{t.Fatalf("off-link target selected interface %q",got)}
 if got:=localInterfaceForTarget("2001:db8::7",interfaces);got!=""{t.Fatalf("IPv6 target selected ARP interface %q",got)}
}
func TestValidateARPInterfaceName(t *testing.T){
 if validateARPInterfaceName("eth0")!=nil{t.Fatal("valid interface rejected")}
 if validateARPInterfaceName("eth0\nwhoami")==nil{t.Fatal("control character accepted")}
}
func TestARPProbeRejectsInvalidContextAndInterfaceBeforeExecution(t *testing.T) {
	prober := SystemARPProber{}
	if got := prober.Probe(nil, "192.0.2.1", "eth0", time.Second); got.Status != ProbeUnavailable {
		t.Fatalf("nil context status=%s", got.Status)
	}
	if got := prober.Probe(context.Background(), "192.0.2.1", "-Ievil", time.Second); got.Status != ProbeUnavailable {
		t.Fatalf("option-like interface status=%s", got.Status)
	}
	if got := prober.Probe(context.Background(), "192.0.2.1", "eth0", time.Millisecond); got.Status != ProbeUnavailable {
		t.Fatalf("invalid timeout status=%s", got.Status)
	}
}

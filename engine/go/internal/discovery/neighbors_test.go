package discovery

import "testing"

func TestNeighborCacheParserSupportsCommonFormats(t *testing.T){
 output:=[]byte("? (192.0.2.1) at 00:11:22:33:44:55 on en0\n192.0.2.2 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n  192.0.2.3          00-aa-bb-cc-dd-ee     dynamic\n")
 got:=ParseNeighborTable(output,[]string{"192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4"})
 if len(got)!=3{t.Fatalf("parsed entries=%v",got)}
 if got["192.0.2.3"]!="00:AA:BB:CC:DD:EE"{t.Fatalf("Windows MAC=%q",got["192.0.2.3"])}
}
func TestNormalizeMAC(t *testing.T){
 if got:=NormalizeMAC("aa-bb-cc-dd-ee-ff");got!="AA:BB:CC:DD:EE:FF"{t.Fatalf("got %s",got)}
 if got:=NormalizeMAC("not-a-mac");got!=""{t.Fatalf("invalid MAC normalized to %s",got)}
}
func TestFilterInterfacesByScope(t *testing.T){
 interfaces:=[]InterfaceInfo{{Name:"lan0",Addresses:[]InterfaceAddress{{Address:"192.0.2.1",Prefix:"192.0.2.0/24"}}},{Name:"other",Addresses:[]InterfaceAddress{{Address:"198.51.100.1",Prefix:"198.51.100.0/24"}}}}
 got:=FilterInterfacesByScope(interfaces,[]string{"192.0.2.0/25"})
 if len(got)!=1||got[0].Name!="lan0"{t.Fatalf("filtered interfaces=%v",got)}
}

package discovery

import "testing"

func TestParseInterfaceAddressPreservesHostAddressAndMasksPrefix(t *testing.T) {
	got,ok:=parseInterfaceAddress("192.0.2.10/24")
	if !ok{t.Fatal("valid interface address rejected")}
	if got.Address!="192.0.2.10"||got.Prefix!="192.0.2.0/24"{t.Fatalf("got %+v",got)}
	if err:=ValidateInterfaceInfo(InterfaceInfo{Name:"eth0",Index:2,MTU:1500,Addresses:[]InterfaceAddress{got}});err!=nil{t.Fatal(err)}
}
func TestParseIPv6InterfaceAddressPreservesHostAddress(t *testing.T) {
	got,ok:=parseInterfaceAddress("2001:db8:1::42/64")
	if !ok{t.Fatal("valid IPv6 interface address rejected")}
	if got.Address!="2001:db8:1::42"||got.Prefix!="2001:db8:1::/64"{t.Fatalf("got %+v",got)}
}
func TestValidateInterfaceInfoRejectsAddressOutsidePrefix(t *testing.T) {
	info:=InterfaceInfo{Name:"eth0",Index:1,MTU:1500,Addresses:[]InterfaceAddress{{Address:"192.0.3.10",Prefix:"192.0.2.0/24"}}}
	if ValidateInterfaceInfo(info)==nil{t.Fatal("address outside interface prefix accepted")}
}

func TestNormalizeInterfaceMTUSentinel(t *testing.T) {
	if got:=normalizeInterfaceMTU(-1);got!=0 { t.Fatalf("negative OS MTU sentinel normalized to %d, want 0",got) }
	if got:=normalizeInterfaceMTU(1500);got!=1500 { t.Fatalf("valid MTU changed to %d",got) }
}

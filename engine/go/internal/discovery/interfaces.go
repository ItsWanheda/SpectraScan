package discovery

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
)

type InterfaceAddress struct {
	Address string `json:"address"`
	Prefix string `json:"prefix"`
}
type InterfaceInfo struct {
	Name string `json:"name"`
	Index int `json:"index"`
	MTU int `json:"mtu"`
	Up bool `json:"up"`
	MAC string `json:"mac,omitempty"`
	Addresses []InterfaceAddress `json:"addresses"`
}
type InterfaceSource interface { Collect() ([]InterfaceInfo, error) }
type SystemInterfaceSource struct{}

// normalizeInterfaceMTU maps the OS sentinel for an unavailable MTU to zero,
 // the versioned report contract's documented "unknown" value.
func normalizeInterfaceMTU(value int) int {
	if value < 0 { return 0 }
	return value
}

func (SystemInterfaceSource) Collect() ([]InterfaceInfo,error) {
	interfaces,err:=net.Interfaces()
	if err!=nil{return nil,fmt.Errorf("list network interfaces: %w",err)}
	result:=make([]InterfaceInfo,0,len(interfaces))
	for _,item:=range interfaces{
		info:=InterfaceInfo{Name:item.Name,Index:item.Index,MTU:normalizeInterfaceMTU(item.MTU),Up:item.Flags&net.FlagUp!=0,Addresses:[]InterfaceAddress{}}
		if len(item.HardwareAddr)==6{info.MAC=NormalizeMAC(item.HardwareAddr.String())}
		addresses,addrErr:=item.Addrs()
		if addrErr==nil{for _,raw:=range addresses{address,ok:=parseInterfaceAddress(raw.String());if ok{info.Addresses=append(info.Addresses,address)}}}
		sort.Slice(info.Addresses,func(i,j int)bool{
			if info.Addresses[i].Prefix==info.Addresses[j].Prefix{return info.Addresses[i].Address<info.Addresses[j].Address}
			return info.Addresses[i].Prefix<info.Addresses[j].Prefix
		})
		result=append(result,info)
	}
	sort.Slice(result,func(i,j int)bool{return result[i].Name<result[j].Name})
	return result,nil
}

// parseInterfaceAddress preserves the assigned host address separately from
// its normalized network prefix. Masking the address itself loses the local
// interface IP and can cause the ARP provider to probe the scanner's own IP.
func parseInterfaceAddress(value string)(InterfaceAddress,bool) {
	prefix,err:=netip.ParsePrefix(value)
	if err!=nil{return InterfaceAddress{},false}
	address:=prefix.Addr()
	if address.Zone()!=""||address.IsUnspecified()||address.IsMulticast()||address.Is4In6(){return InterfaceAddress{},false}
	return InterfaceAddress{Address:address.String(),Prefix:prefix.Masked().String()},true
}

func FilterInterfacesByScope(interfaces []InterfaceInfo,scopes []string)[]InterfaceInfo {
	prefixes:=make([]netip.Prefix,0,len(scopes))
	for _,item:=range scopes{if prefix,err:=parsePrefixOrAddress(item);err==nil{prefixes=append(prefixes,prefix)}}
	filtered:=make([]InterfaceInfo,0,len(interfaces))
	for _,item:=range interfaces{
		copyItem:=item
		copyItem.Addresses=make([]InterfaceAddress,0,len(item.Addresses))
		for _,address:=range item.Addresses{
			local,err:=netip.ParsePrefix(address.Prefix);if err!=nil{continue}
			for _,scope:=range prefixes{
				if local.Addr().Is4()!=scope.Addr().Is4(){continue}
				if local.Contains(scope.Addr())||scope.Contains(local.Addr()){copyItem.Addresses=append(copyItem.Addresses,address);break}
			}
		}
		if len(copyItem.Addresses)>0{filtered=append(filtered,copyItem)}
	}
	return filtered
}

func ValidateInterfaceInfo(info InterfaceInfo)error {
	if info.Name==""||info.Index<0||info.MTU<0{return fmt.Errorf("invalid interface metadata")}
	for _,item:=range info.Addresses{
		address,err:=netip.ParseAddr(item.Address)
		if err!=nil||address.Zone()!=""||address.Is4In6(){return fmt.Errorf("invalid interface address %q",item.Address)}
		prefix,err:=netip.ParsePrefix(item.Prefix)
		if err!=nil||prefix.Addr().Is4()!=address.Is4()||!prefix.Contains(address){return fmt.Errorf("interface address %q does not belong to prefix %q",item.Address,item.Prefix)}
	}
	return nil
}

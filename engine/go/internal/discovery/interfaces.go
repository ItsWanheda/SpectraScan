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

type InterfaceSource interface {
	Collect() ([]InterfaceInfo, error)
}

type SystemInterfaceSource struct{}

func (SystemInterfaceSource) Collect() ([]InterfaceInfo, error) {
	interfaces, err := net.Interfaces()
	if err != nil { return nil, fmt.Errorf("list network interfaces: %w", err) }
	result := make([]InterfaceInfo, 0, len(interfaces))
	for _, item := range interfaces {
		info := InterfaceInfo{Name:item.Name, Index:item.Index, MTU:item.MTU, Up:item.Flags&net.FlagUp != 0, Addresses:[]InterfaceAddress{}}
		if len(item.HardwareAddr) == 6 { info.MAC = NormalizeMAC(item.HardwareAddr.String()) }
		addresses, addrErr := item.Addrs()
		if addrErr == nil {
			for _, raw := range addresses {
				prefix, parseErr := netip.ParsePrefix(raw.String())
				if parseErr != nil { continue }
				prefix = prefix.Masked()
				if prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() { continue }
				info.Addresses = append(info.Addresses, InterfaceAddress{Address:prefix.Addr().String(), Prefix:prefix.String()})
			}
		}
		sort.Slice(info.Addresses, func(i,j int) bool { return info.Addresses[i].Prefix < info.Addresses[j].Prefix })
		result = append(result, info)
	}
	sort.Slice(result, func(i,j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

func FilterInterfacesByScope(interfaces []InterfaceInfo, scopes []string) []InterfaceInfo {
	prefixes := make([]netip.Prefix, 0, len(scopes))
	for _, item := range scopes { if prefix, err := parsePrefixOrAddress(item); err == nil { prefixes = append(prefixes, prefix) } }
	filtered := make([]InterfaceInfo, 0, len(interfaces))
	for _, item := range interfaces {
		copyItem := item
		copyItem.Addresses = make([]InterfaceAddress, 0, len(item.Addresses))
		for _, address := range item.Addresses {
			local, err := netip.ParsePrefix(address.Prefix)
			if err != nil { continue }
			for _, scope := range prefixes {
				if local.Addr().Is4() != scope.Addr().Is4() { continue }
				if local.Contains(scope.Addr()) || scope.Contains(local.Addr()) {
					copyItem.Addresses = append(copyItem.Addresses, address)
					break
				}
			}
		}
		if len(copyItem.Addresses) > 0 { filtered = append(filtered, copyItem) }
	}
	return filtered
}

func ValidateInterfaceInfo(info InterfaceInfo) error {
	if info.Name == "" || info.Index < 0 || info.MTU < 0 { return fmt.Errorf("invalid interface metadata") }
	return nil
}

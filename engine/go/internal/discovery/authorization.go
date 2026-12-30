package discovery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
)

const maxAuthorizationBytes = 64 << 10

type AuthorizationFile struct {
	Authorized bool `json:"authorized"`
	AuthorizedBy string `json:"authorized_by"`
	Ticket string `json:"ticket"`
	ExpiresAt time.Time `json:"expires_at"`
	Networks []string `json:"networks"`
	Purpose string `json:"purpose"`
}

func LoadAuthorization(path string, now time.Time) (AuthorizationFile, error) {
	if strings.TrimSpace(path) == "" { return AuthorizationFile{}, fmt.Errorf("authorization file is required") }
	info, err := os.Lstat(path)
	if err != nil { return AuthorizationFile{}, fmt.Errorf("stat authorization file: %w", err) }
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() { return AuthorizationFile{}, fmt.Errorf("authorization file must be a regular, non-symlink file") }
	if info.Size() <= 0 || info.Size() > maxAuthorizationBytes { return AuthorizationFile{}, fmt.Errorf("authorization file size must be between 1 and %d bytes", maxAuthorizationBytes) }
	data, err := os.ReadFile(path)
	if err != nil { return AuthorizationFile{}, fmt.Errorf("read authorization file: %w", err) }
	var approval AuthorizationFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&approval); err != nil { return AuthorizationFile{}, fmt.Errorf("decode authorization file: %w", err) }
	if err := decoder.Decode(new(any)); err != io.EOF { return AuthorizationFile{}, fmt.Errorf("authorization file must contain one JSON object") }
	if err := approval.Validate(now); err != nil { return AuthorizationFile{}, err }
	return approval, nil
}

func (a AuthorizationFile) Validate(now time.Time) error {
	if !a.Authorized { return fmt.Errorf("authorization record must explicitly set authorized=true") }
	if strings.TrimSpace(a.AuthorizedBy)=="" || strings.TrimSpace(a.Ticket)=="" || strings.TrimSpace(a.Purpose)=="" { return fmt.Errorf("authorization requires authorized_by, ticket, and purpose") }
	if len(a.AuthorizedBy)>160 || len(a.Ticket)>160 || len(a.Purpose)>500 { return fmt.Errorf("authorization metadata exceeds field limits") }
	if a.ExpiresAt.IsZero() { return fmt.Errorf("authorization expires_at must be timezone-aware RFC3339") }
	if !now.Before(a.ExpiresAt) { return fmt.Errorf("authorization record has expired") }
	if len(a.Networks)==0 || len(a.Networks)>256 { return fmt.Errorf("authorization must contain between 1 and 256 networks") }
	for _,value:=range a.Networks { if _,err:=parsePrefixOrAddress(value);err!=nil { return fmt.Errorf("invalid authorized network %q: %w",value,err) } }
	return nil
}

func parsePrefixOrAddress(value string) (netip.Prefix,error) {
	value=strings.TrimSpace(value)
	if value=="" { return netip.Prefix{},fmt.Errorf("empty scope") }
	if address,err:=netip.ParseAddr(value);err==nil {
		if address.Zone()!="" || address.Is4In6() || address.IsUnspecified() || address.IsMulticast() { return netip.Prefix{},fmt.Errorf("unsupported IP address") }
		return netip.PrefixFrom(address,address.BitLen()),nil
	}
	prefix,err:=netip.ParsePrefix(value)
	if err!=nil { return netip.Prefix{},err }
	prefix=prefix.Masked()
	if prefix.Addr().Zone()!="" || prefix.Addr().Is4In6() || prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() { return netip.Prefix{},fmt.Errorf("unsupported IP network") }
	return prefix,nil
}

func ExpandAuthorizedScope(approval AuthorizationFile,requested []string,maxTargets int,now time.Time)([]string,[]string,error) {
	if err:=approval.Validate(now);err!=nil { return nil,nil,err }
	if maxTargets<1 || maxTargets>4096 { return nil,nil,fmt.Errorf("max targets must be between 1 and 4096") }
	if len(requested)==0 || len(requested)>256 { return nil,nil,fmt.Errorf("provide between 1 and 256 explicit scope entries") }
	authorized:=make([]netip.Prefix,0,len(approval.Networks))
	for _,item:=range approval.Networks { prefix,err:=parsePrefixOrAddress(item);if err!=nil{return nil,nil,err};authorized=append(authorized,prefix) }
	prefixes:=make([]netip.Prefix,0,len(requested))
	seenPrefixes:=make(map[string]struct{})
	for _,item:=range requested {
		prefix,err:=parsePrefixOrAddress(item);if err!=nil{return nil,nil,fmt.Errorf("invalid requested scope %q: %w",item,err)}
		contained:=false
		for _,parent:=range authorized {
			if parent.Addr().Is4()==prefix.Addr().Is4() && parent.Bits()<=prefix.Bits() && parent.Contains(prefix.Addr()) { contained=true;break }
		}
		if !contained { return nil,nil,fmt.Errorf("requested scope %s is outside the authorization record",prefix) }
		if _,ok:=seenPrefixes[prefix.String()];!ok { prefixes=append(prefixes,prefix);seenPrefixes[prefix.String()]=struct{}{} }
	}
	targetSet:=make(map[netip.Addr]struct{})
	for _,prefix:=range prefixes {
		hostBits:=prefix.Addr().BitLen()-prefix.Bits()
		if hostBits>12 { return nil,nil,fmt.Errorf("scope %s alone exceeds the %d-target limit",prefix,maxTargets) }
		address:=prefix.Addr()
		var last netip.Addr
		if prefix.Addr().Is4() && prefix.Bits()<=30 {
			last=address
			for i:=0;i<(1<<hostBits)-1;i++ { last=last.Next() }
		}
		for prefix.Contains(address) {
			include:=true
			if prefix.Addr().Is4() && prefix.Bits()<=30 && (address==prefix.Addr() || address==last) { include=false
			} else if prefix.Addr().Is6() && prefix.Bits()<128 && address==prefix.Addr() { include=false }
			if include {
				targetSet[address]=struct{}{}
				if len(targetSet)>maxTargets { return nil,nil,fmt.Errorf("requested scope expands beyond the %d-target limit",maxTargets) }
			}
			next:=address.Next();if !next.IsValid(){break};address=next
		}
	}
	targets:=make([]netip.Addr,0,len(targetSet))
	for address:=range targetSet { targets=append(targets,address) }
	sortAddrs(targets)
	targetStrings:=make([]string,len(targets))
	for i,address:=range targets { targetStrings[i]=address.String() }
	scopeStrings:=make([]string,len(prefixes))
	for i,prefix:=range prefixes { scopeStrings[i]=prefix.String() }
	return scopeStrings,targetStrings,nil
}

func sortAddrs(addresses []netip.Addr) {
	for i:=1;i<len(addresses);i++ {
		for j:=i;j>0 && addresses[j].Less(addresses[j-1]);j-- { addresses[j],addresses[j-1]=addresses[j-1],addresses[j] }
	}
}

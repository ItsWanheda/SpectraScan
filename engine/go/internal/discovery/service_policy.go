package discovery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
)

const maxServicePolicyBytes = 64 << 10

type ServicePolicyEntry struct {
	Address string `json:"address"`
	Port uint16 `json:"port"`
}
type ServicePolicyFile struct {
	Version string `json:"version"`
	Allowed []ServicePolicyEntry `json:"allowed"`
}
type ServicePolicy struct { allowed map[string]map[uint16]struct{} }

func LoadServicePolicy(path string)(*ServicePolicy,error) {
	if path=="" { return nil,nil }
	info,err:=os.Lstat(path)
	if err!=nil{return nil,fmt.Errorf("stat service policy: %w",err)}
	if info.Mode()&os.ModeSymlink!=0||!info.Mode().IsRegular(){return nil,fmt.Errorf("service policy must be a regular non-symlink file")}
	if info.Size()<=0||info.Size()>maxServicePolicyBytes{return nil,fmt.Errorf("service policy size must be between 1 and %d bytes",maxServicePolicyBytes)}
	data,err:=os.ReadFile(path)
	if err!=nil{return nil,fmt.Errorf("read service policy: %w",err)}
	var file ServicePolicyFile
	decoder:=json.NewDecoder(bytes.NewReader(data));decoder.DisallowUnknownFields()
	if err:=decoder.Decode(&file);err!=nil{return nil,fmt.Errorf("decode service policy: %w",err)}
	if err:=decoder.Decode(new(any));err!=io.EOF{return nil,fmt.Errorf("service policy must contain one JSON object")}
	if file.Version!="1.0"||len(file.Allowed)==0||len(file.Allowed)>8192{return nil,fmt.Errorf("service policy requires version 1.0 and 1–8192 allowed endpoints")}
	policy:=&ServicePolicy{allowed:map[string]map[uint16]struct{}{}}
	for _,entry:=range file.Allowed {
		address,err:=netip.ParseAddr(entry.Address)
		if err!=nil||address.Zone()!=""||address.IsUnspecified()||address.IsMulticast()||address.Is4In6()||entry.Port==0{return nil,fmt.Errorf("invalid allowed service endpoint %q:%d",entry.Address,entry.Port)}
		key:=address.String()
		if policy.allowed[key]==nil{policy.allowed[key]=map[uint16]struct{}{}}
		if _,exists:=policy.allowed[key][entry.Port];exists{return nil,fmt.Errorf("duplicate allowed service endpoint %s:%d",key,entry.Port)}
		policy.allowed[key][entry.Port]=struct{}{}
	}
	return policy,nil
}

func (p *ServicePolicy) Evaluate(address string,port uint16)string {
	if p==nil{return "not_evaluated"}
	ports,ok:=p.allowed[address]
	if !ok{return "unexpected"}
	if _,ok:=ports[port];ok{return "expected"}
	return "unexpected"
}

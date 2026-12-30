// Package segmentation derives IP-prefix segmentation intelligence without
// pretending that address grouping proves VLAN membership or L2 connectivity.
package segmentation

import (
 "crypto/sha256"
 "encoding/hex"
 "fmt"
 "net/netip"
 "sort"
 "strings"

 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)

const SchemaVersion = "spectrascan-go-segmentation/1.0"
const MaxSegments = 8192
const MaxMemberships = 200000

type Segment struct {
 ID string `json:"id"`
 Prefix string `json:"prefix"`
 AddressFamily string `json:"address_family"`
 Kind string `json:"kind"`
 Classification string `json:"classification"`
 InterfaceName string `json:"interface_name,omitempty"`
 InterfaceIndex int `json:"interface_index,omitempty"`
 HostCount int `json:"host_count"`
 ResponsiveHostCount int `json:"responsive_host_count"`
 ConfirmedTCPPorts int `json:"confirmed_tcp_ports"`
 ConfirmedServices int `json:"confirmed_services"`
 ObservedL2Neighbors int `json:"observed_l2_neighbors"`
}
type Membership struct { Host string `json:"host"`; SegmentID string `json:"segment_id"`; Classification string `json:"classification"`; Method string `json:"method"`; InterfaceName string `json:"interface_name,omitempty"`; MACAddress string `json:"mac_address,omitempty"`; EvidenceMethod string `json:"evidence_method,omitempty"` }
type Relationship struct { FirstSegment string `json:"first_segment"`; SecondSegment string `json:"second_segment"`; Relationship string `json:"relationship"`; Classification string `json:"classification"` }
type Report struct {
 Schema string `json:"schema"`; SnapshotID string `json:"snapshot_id"`; Status string `json:"status"`
 Segments []Segment `json:"segments"`; Memberships []Membership `json:"memberships"`; Relationships []Relationship `json:"relationships"`
 Summary Summary `json:"summary"`; Limitations []string `json:"limitations"`
}
type Summary struct {
 Segments int `json:"segments"`; Hosts int `json:"hosts"`; ResponsiveHosts int `json:"responsive_hosts"`
 HostsWithoutPrefixMapping int `json:"hosts_without_prefix_mapping"`; OverlappingPrefixes int `json:"overlapping_prefixes"`
 IPv4Segments int `json:"ipv4_segments"`; IPv6Segments int `json:"ipv6_segments"`
 ObservedL2Memberships int `json:"observed_l2_memberships"`
}

// Analyze maps observed targets to explicitly requested IP prefixes and
// scanner-interface prefixes. It does not infer VLAN IDs, gateways, ACLs,
// isolation, or host-to-host reachability.
func Analyze(input discovery.Report) (Report,error) {
 if input.Schema!="spectrascan-discovery/1.0"||strings.TrimSpace(input.SnapshotID)==""{return Report{},fmt.Errorf("a versioned SpectraScan discovery report is required")}
 if input.Status!="completed"&&input.Status!="partial"{return Report{},fmt.Errorf("unsupported discovery status %q",input.Status)}
 out:=Report{Schema:SchemaVersion,SnapshotID:input.SnapshotID,Status:input.Status,Segments:[]Segment{},Memberships:[]Membership{},Relationships:[]Relationship{},Limitations:[]string{
  "Segments are IP-prefix groups derived from requested scope and local interface inventory, not verified VLANs or Layer-2 broadcast domains.",
  "Host membership is prefix-based; it does not prove physical attachment, gateway path, or ACL policy.",
  "No segmentation bypass, inter-host connectivity, firewall rule, or isolation claim is inferred from co-membership or co-discovery.",
  "Interface prefixes describe interfaces visible to the scanner; remote target prefixes are authorized scope groups unless independently observed as local interfaces.",
 }}
 type candidate struct{prefix netip.Prefix;kind,ifname string;index int;class string}
 candidates:=map[string]candidate{}
 add:=func(raw,kind,ifname string,index int,class string)error{
  p,err:=netip.ParsePrefix(strings.TrimSpace(raw));if err!=nil{return fmt.Errorf("invalid %s prefix %q",kind,raw)}
  if p.Addr().Zone()!=""||p.Addr().Is4In6()||p.Addr().IsUnspecified()||p.Addr().IsMulticast(){return fmt.Errorf("unsupported %s prefix %q",kind,raw)}
  p=p.Masked();key:=kind+"|"+p.String()+"|"+ifname
  if _,ok:=candidates[key];!ok{candidates[key]=candidate{prefix:p,kind:kind,ifname:ifname,index:index,class:class}}
  return nil
 }
 for _,raw:=range input.RequestedScopes{p,err:=parseScope(raw);if err!=nil{return Report{},err};if err:=add(p.String(),"authorized_scope","",0,"observed_scope");err!=nil{return Report{},err}}
 for _,iface:=range input.Interfaces{for _,addr:=range iface.Addresses{if err:=add(addr.Prefix,"local_interface",iface.Name,iface.Index,"observed_interface");err!=nil{return Report{},err}}}
 if len(candidates)>MaxSegments{return Report{},fmt.Errorf("segmentation report exceeds %d segments",MaxSegments)}
 keys:=make([]string,0,len(candidates));for k:=range candidates{keys=append(keys,k)};sort.Strings(keys)
 segmentIndex:=map[string]int{};prefixIDs:=map[string][]string{}
 for _,k:=range keys{c:=candidates[k];family:="ipv6";if c.prefix.Addr().Is4(){family="ipv4"};id:="segment:"+digest(c.kind+"|"+c.prefix.String()+"|"+c.ifname)
  segmentIndex[id]=len(out.Segments);prefixIDs[c.prefix.String()]=append(prefixIDs[c.prefix.String()],id)
  out.Segments=append(out.Segments,Segment{ID:id,Prefix:c.prefix.String(),AddressFamily:family,Kind:c.kind,Classification:c.class,InterfaceName:c.ifname,InterfaceIndex:c.index})
 }
 for key:=range prefixIDs{sort.Strings(prefixIDs[key])}
 seenHosts:=map[string]bool{}
 for _,host:=range input.Targets{
  address,err:=netip.ParseAddr(strings.TrimSpace(host.Address));if err!=nil||address.Zone()!=""||address.IsUnspecified()||address.IsMulticast(){return Report{},fmt.Errorf("invalid target address %q",host.Address)}
  address=address.Unmap()
  seenPorts:=map[uint16]bool{};connectedPorts:=map[uint16]bool{}
  for _,response:=range host.TCPResponses{if response.Port==0||(response.State!="connected"&&response.State!="refused"){return Report{},fmt.Errorf("target %s has invalid TCP observation",address)};if seenPorts[response.Port]{return Report{},fmt.Errorf("target %s has duplicate TCP observation for port %d",address,response.Port)};seenPorts[response.Port]=true;if response.State=="connected"{connectedPorts[response.Port]=true}}
  if seenHosts[address.String()]{return Report{},fmt.Errorf("duplicate target address %s",address)};seenHosts[address.String()]=true
  out.Summary.Hosts++;responsive:=host.Status=="responsive"||host.Status=="neighbor_cache_only";if responsive{out.Summary.ResponsiveHosts++}
  bestIDs:=[]string{}
  for bits:=address.BitLen();bits>=0;bits--{key:=netip.PrefixFrom(address,bits).Masked().String();if ids,ok:=prefixIDs[key];ok{bestIDs=ids;break}}
  if len(bestIDs)==0{out.Summary.HostsWithoutPrefixMapping++;continue}
  for _,id:=range bestIDs{idx:=segmentIndex[id];segment:=&out.Segments[idx];segment.HostCount++;if responsive{segment.ResponsiveHostCount++}
   segment.ConfirmedTCPPorts+=len(connectedPorts);for _,svc:=range host.Services{if svc.Confirmed&&connectedPorts[svc.Port]{segment.ConfirmedServices++}}
   membership:=Membership{Host:address.String(),SegmentID:id,Classification:"inferred",Method:"longest_matching_ip_prefix"}
   if segment.Kind=="local_interface"{membership.InterfaceName=segment.InterfaceName;if hostHasARPReply(host,segment.InterfaceName){membership.Classification="observed";membership.Method="direct_arp_reply_on_local_interface";membership.EvidenceMethod="arp_reply";membership.MACAddress=host.MACAddress;segment.ObservedL2Neighbors++;out.Summary.ObservedL2Memberships++}}
   if len(out.Memberships)>=MaxMemberships{return Report{},fmt.Errorf("segmentation report exceeds %d memberships",MaxMemberships)}
   out.Memberships=append(out.Memberships,membership)
  }
 }
 if len(out.Memberships)>MaxMemberships{return Report{},fmt.Errorf("segmentation report exceeds %d memberships",MaxMemberships)}
 // Enumerate same-prefix and ancestor-prefix relationships in O(prefix bits × segments),
 // rather than comparing every pair of segments.
 relationshipSet:=map[string]bool{};relationshipOverflow:=false
 addRelationship:=func(a,b string){if a==b||relationshipOverflow{return};if b<a{a,b=b,a};key:=a+"|"+b;if relationshipSet[key]{return};if len(out.Relationships)>=MaxMemberships{relationshipOverflow=true;return};relationshipSet[key]=true;out.Relationships=append(out.Relationships,Relationship{FirstSegment:a,SecondSegment:b,Relationship:"overlapping_or_nested_prefixes",Classification:"observed"})}
 for prefix,ids:=range prefixIDs{for i:=0;i<len(ids);i++{for j:=i+1;j<len(ids);j++{addRelationship(ids[i],ids[j])}}
  p,_:=netip.ParsePrefix(prefix)
  for bits:=p.Bits()-1;bits>=0;bits--{ancestor:=netip.PrefixFrom(p.Addr(),bits).Masked().String();for _,parentID:=range prefixIDs[ancestor]{for _,childID:=range ids{addRelationship(parentID,childID)}}}
 }
 if relationshipOverflow{return Report{},fmt.Errorf("segmentation relationships exceed %d",MaxMemberships)}
 sort.Slice(out.Memberships,func(i,j int)bool{if out.Memberships[i].Host!=out.Memberships[j].Host{return out.Memberships[i].Host<out.Memberships[j].Host};return out.Memberships[i].SegmentID<out.Memberships[j].SegmentID})
 sort.Slice(out.Relationships,func(i,j int)bool{if out.Relationships[i].FirstSegment!=out.Relationships[j].FirstSegment{return out.Relationships[i].FirstSegment<out.Relationships[j].FirstSegment};return out.Relationships[i].SecondSegment<out.Relationships[j].SecondSegment})
 for _,s:=range out.Segments{if s.AddressFamily=="ipv4"{out.Summary.IPv4Segments++}else{out.Summary.IPv6Segments++}}
 out.Summary.Segments=len(out.Segments);out.Summary.OverlappingPrefixes=len(out.Relationships);return out,nil
}
func parseScope(raw string)(netip.Prefix,error){
 raw=strings.TrimSpace(raw)
 if p,err:=netip.ParsePrefix(raw);err==nil{if p.Addr().Zone()!=""||p.Addr().Is4In6()||p.Addr().IsUnspecified()||p.Addr().IsMulticast(){return netip.Prefix{},fmt.Errorf("unsupported requested scope %q",raw)};return p.Masked(),nil}
 a,err:=netip.ParseAddr(raw);if err!=nil||a.Zone()!=""||a.Is4In6()||a.IsUnspecified()||a.IsMulticast(){return netip.Prefix{},fmt.Errorf("invalid requested scope %q",raw)}
 return netip.PrefixFrom(a,a.BitLen()),nil
}
func countConnected(in []discovery.TCPResponse)int{n:=0;for _,p:=range in{if p.State=="connected"{n++}};return n}
func digest(value string)string{sum:=sha256.Sum256([]byte(value));return hex.EncodeToString(sum[:])[:24]}

func hostHasARPReply(host discovery.HostResult,interfaceName string)bool{
 if interfaceName==""{return false}
 for _,evidence:=range host.Evidence{if evidence.Method!="arp_reply"{continue};observedInterface,ok:=evidence.Details["interface"].(string);if ok&&observedInterface==interfaceName{return true}}
 return false
}

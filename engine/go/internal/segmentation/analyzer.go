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
}
type Membership struct {
 Host string `json:"host"`
 SegmentID string `json:"segment_id"`
 Classification string `json:"classification"`
 Method string `json:"method"`
}
type Relationship struct {
 FirstSegment string `json:"first_segment"`
 SecondSegment string `json:"second_segment"`
 Relationship string `json:"relationship"`
 Classification string `json:"classification"`
}
type Report struct {
 Schema string `json:"schema"`
 SnapshotID string `json:"snapshot_id"`
 Status string `json:"status"`
 Segments []Segment `json:"segments"`
 Memberships []Membership `json:"memberships"`
 Relationships []Relationship `json:"relationships"`
 Summary Summary `json:"summary"`
 Limitations []string `json:"limitations"`
}
type Summary struct {
 Segments int `json:"segments"`
 Hosts int `json:"hosts"`
 ResponsiveHosts int `json:"responsive_hosts"`
 HostsWithoutPrefixMapping int `json:"hosts_without_prefix_mapping"`
 OverlappingPrefixes int `json:"overlapping_prefixes"`
 IPv4Segments int `json:"ipv4_segments"`
 IPv6Segments int `json:"ipv6_segments"`
}

// Analyze maps observed targets to explicitly requested IP prefixes and
// scanner-interface prefixes. It does not infer VLAN IDs, gateways, ACLs,
// isolation, or host-to-host reachability.
func Analyze(input discovery.Report) (Report,error) {
 if input.Schema!="spectrascan-discovery/1.0" || strings.TrimSpace(input.SnapshotID)=="" { return Report{},fmt.Errorf("a versioned SpectraScan discovery report is required") }
 if input.Status!="completed" && input.Status!="partial" { return Report{},fmt.Errorf("unsupported discovery status %q",input.Status) }
 out:=Report{Schema:SchemaVersion,SnapshotID:input.SnapshotID,Status:input.Status,Segments:[]Segment{},Memberships:[]Membership{},Relationships:[]Relationship{},Limitations:[]string{
  "Segments are IP-prefix groups derived from requested scope and local interface inventory, not verified VLANs or Layer-2 broadcast domains.",
  "Host membership is prefix-based; it does not prove physical attachment, gateway path, or ACL policy.",
  "No segmentation bypass, inter-host connectivity, firewall rule, or isolation claim is inferred from co-membership or co-discovery.",
  "Interface prefixes describe interfaces visible to the scanner; remote target prefixes are authorized scope groups unless independently observed as local interfaces.",
 }}
 type candidate struct { prefix netip.Prefix; kind,ifname string; ifindex int; class string }
 candidates:=map[string]candidate{}
 add:=func(raw,kind,ifname string,index int,class string)error{
  p,err:=netip.ParsePrefix(raw);if err!=nil{return fmt.Errorf("invalid %s prefix %q",kind,raw)};p=p.Masked()
  key:=kind+"|"+p.String()+"|"+ifname
  if _,ok:=candidates[key];!ok{candidates[key]=candidate{prefix:p,kind:kind,ifname:ifname,ifindex:index,class:class}}
  return nil
 }
 for _,raw:=range input.RequestedScopes { p,err:=parseScope(raw);if err!=nil{return Report{},err};if err:=add(p.String(),"authorized_scope","",0,"observed_scope") ;err!=nil{return Report{},err} }
 for _,iface:=range input.Interfaces {
  for _,addr:=range iface.Addresses { if err:=add(addr.Prefix,"local_interface",iface.Name,iface.Index,"observed_interface");err!=nil{return Report{},err} }
 }
 if len(candidates)>MaxSegments{return Report{},fmt.Errorf("segmentation report exceeds %d segments",MaxSegments)}
 keys:=make([]string,0,len(candidates));for k:=range candidates{keys=append(keys,k)};sort.Strings(keys)
 segmentIndex:=map[string]int{}
 for _,k:=range keys { c:=candidates[k];family:="ipv6";if c.prefix.Addr().Is4(){family="ipv4"};id:="segment:"+digest(c.kind+"|"+c.prefix.String()+"|"+c.ifname)
  segmentIndex[id]=len(out.Segments);out.Segments=append(out.Segments,Segment{ID:id,Prefix:c.prefix.String(),AddressFamily:family,Kind:c.kind,Classification:c.class,InterfaceName:c.ifname,InterfaceIndex:c.ifindex})
 }
 seenMembership:=map[string]bool{}
 for _,host:=range input.Targets {
  address,err:=netip.ParseAddr(host.Address);if err!=nil{continue};address=address.Unmap();out.Summary.Hosts++
  if host.Status=="responsive"||host.Status=="neighbor_cache_only"{out.Summary.ResponsiveHosts++}
  bestBits:=-1;bestIDs:=[]string{}
  for i:=range out.Segments { seg:=&out.Segments[i];p,_:=netip.ParsePrefix(seg.Prefix);if p.Addr().Is4()!=address.Is4()||!p.Contains(address){continue}
   if p.Bits()>bestBits{bestBits=p.Bits();bestIDs=[]string{seg.ID}}else if p.Bits()==bestBits{bestIDs=append(bestIDs,seg.ID)}
  }
  if len(bestIDs)==0{out.Summary.HostsWithoutPrefixMapping++;continue}
  sort.Strings(bestIDs)
  for _,id:=range bestIDs { key:=host.Address+"|"+id;if seenMembership[key]{continue};seenMembership[key]=true
   idx:=segmentIndex[id];out.Segments[idx].HostCount++
   if host.Status=="responsive"||host.Status=="neighbor_cache_only"{out.Segments[idx].ResponsiveHostCount++}
   out.Segments[idx].ConfirmedTCPPorts+=countConnected(host.TCPResponses)
   for _,svc:=range host.Services{if svc.Confirmed{out.Segments[idx].ConfirmedServices++}}
   out.Memberships=append(out.Memberships,Membership{Host:host.Address,SegmentID:id,Classification:"inferred",Method:"longest_matching_ip_prefix"})
  }
 }
 if len(out.Memberships)>MaxMemberships{return Report{},fmt.Errorf("segmentation report exceeds %d memberships",MaxMemberships)}
 // Overlap is a mathematical prefix relationship, not proof of network adjacency.
 for i:=0;i<len(out.Segments);i++ { a,_:=netip.ParsePrefix(out.Segments[i].Prefix)
  for j:=i+1;j<len(out.Segments);j++ { b,_:=netip.ParsePrefix(out.Segments[j].Prefix)
   if a.Addr().Is4()!=b.Addr().Is4(){continue}
   if a.Contains(b.Addr())||b.Contains(a.Addr()) {
    out.Relationships=append(out.Relationships,Relationship{FirstSegment:out.Segments[i].ID,SecondSegment:out.Segments[j].ID,Relationship:"overlapping_or_nested_prefixes",Classification:"observed"})
    out.Summary.OverlappingPrefixes++
   }
  }
 }
 sort.Slice(out.Memberships,func(i,j int)bool{if out.Memberships[i].Host!=out.Memberships[j].Host{return out.Memberships[i].Host<out.Memberships[j].Host};return out.Memberships[i].SegmentID<out.Memberships[j].SegmentID})
 sort.Slice(out.Relationships,func(i,j int)bool{if out.Relationships[i].FirstSegment!=out.Relationships[j].FirstSegment{return out.Relationships[i].FirstSegment<out.Relationships[j].FirstSegment};return out.Relationships[i].SecondSegment<out.Relationships[j].SecondSegment})
 for _,s:=range out.Segments{if s.AddressFamily=="ipv4"{out.Summary.IPv4Segments++}else{out.Summary.IPv6Segments++}}
 out.Summary.Segments=len(out.Segments);return out,nil
}
func parseScope(raw string)(netip.Prefix,error){raw=strings.TrimSpace(raw);if p,err:=netip.ParsePrefix(raw);err==nil{return p.Masked(),nil};a,err:=netip.ParseAddr(raw);if err!=nil{return netip.Prefix{},fmt.Errorf("invalid requested scope %q",raw)};return netip.PrefixFrom(a,a.BitLen()),nil}
func countConnected(in []discovery.TCPResponse)int{n:=0;for _,p:=range in{if p.State=="connected"{n++}};return n}
func digest(value string)string{sum:=sha256.Sum256([]byte(value));return hex.EncodeToString(sum[:])[:24]}

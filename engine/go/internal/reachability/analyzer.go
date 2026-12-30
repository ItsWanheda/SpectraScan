// Package reachability builds an evidence-backed directed graph from discovery observations.
package reachability

import (
 "crypto/sha256"
 "encoding/hex"
 "fmt"
 "net/netip"
 "sort"
 "strings"
 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)
const SchemaVersion="spectrascan-go-reachability/1.0"
const MaxNodes=200000
const MaxEdges=400000
type Node struct{ID string `json:"id"`;Kind string `json:"kind"`;Label string `json:"label"`;Address string `json:"address,omitempty"`;Port uint16 `json:"port,omitempty"`;State string `json:"state,omitempty"`;Classification string `json:"classification"`}
type Edge struct{ID string `json:"id"`;From string `json:"from"`;To string `json:"to"`;Protocol string `json:"protocol,omitempty"`;Port uint16 `json:"port,omitempty"`;State string `json:"state,omitempty"`;Direction string `json:"direction"`;Relationship string `json:"relationship"`;Classification string `json:"classification"`;EvidenceMethod string `json:"evidence_method"`;Vantage string `json:"vantage,omitempty"`}
type Path struct{Nodes []string `json:"nodes"`;Edges []string `json:"edges"`;Classification string `json:"classification"`}
type Report struct{Schema string `json:"schema"`;SnapshotID string `json:"snapshot_id"`;Status string `json:"status"`;Nodes []Node `json:"nodes"`;Edges []Edge `json:"edges"`;Paths []Path `json:"paths"`;Metadata map[string]any `json:"metadata"`}
func Analyze(input discovery.Report)(Report,error){
 if input.Schema!="spectrascan-discovery/1.0"||strings.TrimSpace(input.SnapshotID)==""{return Report{},fmt.Errorf("a versioned SpectraScan discovery report is required")}
 if input.Status!="completed"&&input.Status!="partial"{return Report{},fmt.Errorf("unsupported discovery status %q",input.Status)}
 out:=Report{Schema:SchemaVersion,SnapshotID:input.SnapshotID,Status:input.Status,Nodes:[]Node{},Edges:[]Edge{},Paths:[]Path{},Metadata:map[string]any{"vantage":"authorized_scanner","reachability_semantics":"successful TCP connects are observed from this scanner only; no global Internet reachability is inferred","endpoint_host_association":"inferred from endpoint and target address in the same discovery record","host_to_host_paths":"not inferred from shared subnet, topology proximity, or co-presence"}}
 scanner:="scanner:"+shortHash(input.SnapshotID);out.Nodes=append(out.Nodes,Node{ID:scanner,Kind:"scanner",Label:"Authorized scanner",Classification:"observed"})
 nodeIDs:=map[string]bool{scanner:true};edgeIDs:=map[string]bool{};seenHosts:=map[string]bool{}
 addNode:=func(n Node){if !nodeIDs[n.ID]{nodeIDs[n.ID]=true;out.Nodes=append(out.Nodes,n)}}
 addEdge:=func(e Edge){if !edgeIDs[e.ID]{edgeIDs[e.ID]=true;out.Edges=append(out.Edges,e)}}
 for _,h:=range input.Targets{
  address,err:=netip.ParseAddr(strings.TrimSpace(h.Address));if err!=nil||address.Zone()!=""||address.IsUnspecified()||address.IsMulticast(){return Report{},fmt.Errorf("invalid target address %q",h.Address)}
  address=address.Unmap();hostKey:=address.String();if seenHosts[hostKey]{return Report{},fmt.Errorf("duplicate target address %s",hostKey)};seenHosts[hostKey]=true
  hid:="host:"+shortHash(strings.ToLower(hostKey));label:=strings.TrimSpace(h.Hostname);if label==""{label=hostKey};addNode(Node{ID:hid,Kind:"host",Label:label,Address:hostKey,Classification:"observed"})
  seenPorts:=map[uint16]bool{}
  for _,p:=range h.TCPResponses{
   if p.Port==0{return Report{},fmt.Errorf("target %s contains port zero",hostKey)}
   if p.State!="connected"&&p.State!="refused"{return Report{},fmt.Errorf("target %s has unsupported TCP state %q",hostKey,p.State)}
   if seenPorts[p.Port]{return Report{},fmt.Errorf("target %s has duplicate TCP observation for port %d",hostKey,p.Port)};seenPorts[p.Port]=true
   eid:="endpoint:"+shortHash(strings.ToLower(hostKey)+":"+fmt.Sprint(p.Port)+"/tcp")
   addNode(Node{ID:eid,Kind:"tcp_endpoint",Label:fmt.Sprintf("%s:%d/tcp",hostKey,p.Port),Address:hostKey,Port:p.Port,State:p.State,Classification:"observed"})
   addEdge(Edge{ID:"edge:"+shortHash(eid+"\x00"+hid),From:eid,To:hid,Port:p.Port,State:p.State,Direction:"endpoint_to_host",Relationship:"endpoint_on_host",Classification:"inferred",EvidenceMethod:"address_port_composition"})
   if p.State=="connected"{edgeID:="edge:"+shortHash(scanner+"\x00"+eid);addEdge(Edge{ID:edgeID,From:scanner,To:eid,Protocol:"tcp",Port:p.Port,State:"connected",Direction:"scanner_to_target",Relationship:"tcp_connect_reachability",Classification:"observed",EvidenceMethod:"tcp_connect_response",Vantage:"authorized_scanner"});out.Paths=append(out.Paths,Path{Nodes:[]string{scanner,eid},Edges:[]string{edgeID},Classification:"observed"})}
  }
 }
 if len(out.Nodes)>MaxNodes||len(out.Edges)>MaxEdges{return Report{},fmt.Errorf("reachability graph exceeds configured safety limits")}
 sort.Slice(out.Nodes,func(i,j int)bool{return out.Nodes[i].ID<out.Nodes[j].ID});sort.Slice(out.Edges,func(i,j int)bool{return out.Edges[i].ID<out.Edges[j].ID});sort.Slice(out.Paths,func(i,j int)bool{return out.Paths[i].Edges[0]<out.Paths[j].Edges[0]})
 return out,nil
}
func shortHash(s string)string{sum:=sha256.Sum256([]byte(s));return hex.EncodeToString(sum[:])[:24]}

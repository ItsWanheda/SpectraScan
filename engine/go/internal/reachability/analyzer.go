// Package reachability builds an evidence-backed directed graph from discovery observations.
package reachability

import (
 "crypto/sha256"
 "encoding/hex"
 "fmt"
 "sort"
 "strings"

 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)

const SchemaVersion = "spectrascan-go-reachability/1.0"
const MaxNodes = 200000
const MaxEdges = 400000

type Node struct { ID string `json:"id"`; Kind string `json:"kind"`; Label string `json:"label"`; Address string `json:"address,omitempty"`; Port uint16 `json:"port,omitempty"`; Classification string `json:"classification"` }
type Edge struct { ID string `json:"id"`; From string `json:"from"`; To string `json:"to"`; Protocol string `json:"protocol"`; Port uint16 `json:"port"`; State string `json:"state"`; Direction string `json:"direction"`; Classification string `json:"classification"`; EvidenceMethod string `json:"evidence_method"`; Vantage string `json:"vantage"` }
type Path struct { Nodes []string `json:"nodes"`; Edges []string `json:"edges"`; Classification string `json:"classification"` }
type Report struct { Schema string `json:"schema"`; SnapshotID string `json:"snapshot_id"`; Status string `json:"status"`; Nodes []Node `json:"nodes"`; Edges []Edge `json:"edges"`; Paths []Path `json:"paths"`; Metadata map[string]any `json:"metadata"` }

// Analyze models only facts present in the discovery report. A successful TCP
// connect creates a scanner-to-endpoint edge; it never invents host-to-host links.
func Analyze(input discovery.Report) (Report,error) {
 if input.Schema!="spectrascan-discovery/1.0"||strings.TrimSpace(input.SnapshotID)==""{return Report{},fmt.Errorf("a versioned SpectraScan discovery report is required")}
 out:=Report{Schema:SchemaVersion,SnapshotID:input.SnapshotID,Status:input.Status,Nodes:[]Node{},Edges:[]Edge{},Paths:[]Path{},Metadata:map[string]any{"vantage":"authorized_scanner","reachability_semantics":"successful TCP connects are observed from this scanner only; no global Internet reachability is inferred","host_to_host_paths":"not inferred from shared subnet, topology proximity, or co-presence"}}
 scanner:="scanner:"+shortHash(input.SnapshotID);out.Nodes=append(out.Nodes,Node{ID:scanner,Kind:"scanner",Label:"Authorized scanner",Classification:"observed"})
 for _,h:=range input.Targets { if strings.TrimSpace(h.Address)==""{continue};hid:="host:"+shortHash(strings.ToLower(h.Address));label:=h.Hostname;if label==""{label=h.Address};out.Nodes=append(out.Nodes,Node{ID:hid,Kind:"host",Label:label,Address:h.Address,Classification:"observed"})
  for _,p:=range h.TCPResponses { if p.State!="connected"&&p.State!="refused"{continue};eid:="endpoint:"+shortHash(strings.ToLower(h.Address)+":"+fmt.Sprint(p.Port)+"/tcp");if p.State=="connected"{out.Nodes=append(out.Nodes,Node{ID:eid,Kind:"tcp_endpoint",Label:fmt.Sprintf("%s:%d/tcp",h.Address,p.Port),Address:h.Address,Port:p.Port,Classification:"observed"})}
   if p.State=="connected"{out.Edges=append(out.Edges,Edge{ID:"edge:"+shortHash(scanner+"\x00"+eid),From:scanner,To:eid,Protocol:"tcp",Port:p.Port,State:"connected",Direction:"scanner_to_target",Classification:"observed",EvidenceMethod:"tcp_connect_response",Vantage:"authorized_scanner"})}
  }
 }
 if len(out.Nodes)>MaxNodes||len(out.Edges)>MaxEdges{return Report{},fmt.Errorf("reachability graph exceeds configured safety limits")}
 sort.Slice(out.Nodes,func(i,j int)bool{return out.Nodes[i].ID<out.Nodes[j].ID});sort.Slice(out.Edges,func(i,j int)bool{return out.Edges[i].ID<out.Edges[j].ID})
 for _,e:=range out.Edges{out.Paths=append(out.Paths,Path{Nodes:[]string{e.From,e.To},Edges:[]string{e.ID},Classification:"observed"})}
 return out,nil
}
func shortHash(s string)string{sum:=sha256.Sum256([]byte(s));return hex.EncodeToString(sum[:])[:24]}

package reachability

import (
 "testing"
 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)
func TestAnalyzeCreatesObservedScannerAndInferredEndpointHostEdges(t *testing.T){
 input:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"snapshot-1",Status:"completed",Targets:[]discovery.HostResult{{Address:"203.0.113.10",TCPResponses:[]discovery.TCPResponse{{Port:443,State:"connected"},{Port:22,State:"refused"}}}}}
 got,err:=Analyze(input);if err!=nil{t.Fatal(err)}
 if len(got.Nodes)!=4{t.Fatalf("expected scanner, host, and two endpoint nodes, got %d",len(got.Nodes))}
 if len(got.Edges)!=3{t.Fatalf("expected one observed reachability and two endpoint-host edges, got %d",len(got.Edges))}
 observed,structural:=0,0
 for _,edge:=range got.Edges{if edge.Relationship=="tcp_connect_reachability"{observed++;if edge.Classification!="observed"||edge.Vantage!="authorized_scanner"{t.Fatalf("invalid observed edge: %+v",edge)}};if edge.Relationship=="endpoint_on_host"{structural++;if edge.Classification!="inferred"{t.Fatalf("endpoint-host association must be inferred: %+v",edge)}}}
 if observed!=1||structural!=2{t.Fatalf("unexpected edge types: observed=%d structural=%d",observed,structural)}
 if len(got.Paths)!=1||got.Paths[0].Classification!="observed"{t.Fatalf("expected only the observed scanner-to-endpoint path: %+v",got.Paths)}
}
func TestAnalyzeRejectsInvalidAndDuplicateObservations(t *testing.T){
 input:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"snapshot-2",Status:"completed",Targets:[]discovery.HostResult{{Address:"10.0.0.1",TCPResponses:[]discovery.TCPResponse{{Port:0,State:"connected"}}}}}
 if _,err:=Analyze(input);err==nil{t.Fatal("expected port-zero rejection")}
 input.Targets=[]discovery.HostResult{{Address:"10.0.0.1"},{Address:"10.0.0.1"}}
 if _,err:=Analyze(input);err==nil{t.Fatal("expected duplicate-host rejection")}
 input.Targets=[]discovery.HostResult{{Address:"10.0.0.1",TCPResponses:[]discovery.TCPResponse{{Port:80,State:"unknown"}}}}
 if _,err:=Analyze(input);err==nil{t.Fatal("expected unsupported-state rejection")}
}
func TestAnalyzeRejectsUnversionedReport(t *testing.T){if _,err:=Analyze(discovery.Report{});err==nil{t.Fatal("expected schema validation error")}}

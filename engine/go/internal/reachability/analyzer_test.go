package reachability

import (
 "testing"
 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)

func TestAnalyzeOnlyCreatesScannerToConfirmedTCPEdges(t *testing.T) {
 input:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"snapshot-1",Status:"completed",Targets:[]discovery.HostResult{{Address:"203.0.113.10",TCPResponses:[]discovery.TCPResponse{{Port:443,State:"connected"},{Port:22,State:"refused"}}}}}
 got,err:=Analyze(input);if err!=nil{t.Fatal(err)}
 if len(got.Edges)!=1{t.Fatalf("expected one connected edge, got %d",len(got.Edges))}
 if got.Edges[0].Vantage!="authorized_scanner"||got.Edges[0].Direction!="scanner_to_target"{t.Fatalf("incorrect reachability semantics: %+v",got.Edges[0])}
 if len(got.Paths)!=1||got.Paths[0].Classification!="observed"{t.Fatalf("expected one evidence-backed path: %+v",got.Paths)}
}
func TestAnalyzeRejectsUnversionedReport(t *testing.T){if _,err:=Analyze(discovery.Report{});err==nil{t.Fatal("expected schema validation error")}}

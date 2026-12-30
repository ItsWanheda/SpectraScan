package segmentation

import (
 "testing"
 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)
func TestAnalyzeMapsHostsToLongestMatchingPrefix(t *testing.T){
 in:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"s1",Status:"completed",RequestedScopes:[]string{"10.0.0.0/8","10.1.0.0/16"},Targets:[]discovery.HostResult{{Address:"10.1.2.3",Status:"responsive",TCPResponses:[]discovery.TCPResponse{{Port:443,State:"connected"}},Services:[]discovery.ServiceObservation{{Confirmed:true}}},{Address:"10.2.3.4",Status:"no_response_observed"}}}
 got,err:=Analyze(in);if err!=nil{t.Fatal(err)}
 if got.Summary.Hosts!=2||len(got.Memberships)!=2{t.Fatalf("unexpected mapping: %+v",got.Summary)}
 var narrow,wide int;for _,s:=range got.Segments{if s.Prefix=="10.1.0.0/16"{narrow=s.HostCount};if s.Prefix=="10.0.0.0/8"{wide=s.HostCount}}
 if narrow!=1||wide!=1{t.Fatalf("longest prefix mapping failed: narrow=%d wide=%d",narrow,wide)}
}
func TestAnalyzeKeepsIPv4AndIPv6Separate(t *testing.T){
 in:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"s2",Status:"completed",RequestedScopes:[]string{"10.0.0.0/24","2001:db8:1::/64"},Targets:[]discovery.HostResult{{Address:"10.0.0.2"},{Address:"2001:db8:1::2"}}}
 got,err:=Analyze(in);if err!=nil{t.Fatal(err)};if got.Summary.IPv4Segments!=1||got.Summary.IPv6Segments!=1||len(got.Memberships)!=2{t.Fatalf("bad address-family mapping: %+v",got.Summary)}
}
func TestAnalyzeDoesNotClaimVLANOrIsolation(t *testing.T){
 in:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"s3",Status:"completed",RequestedScopes:[]string{"192.168.1.0/24"}}
 got,err:=Analyze(in);if err!=nil{t.Fatal(err)}
 if len(got.Limitations)==0||got.Segments[0].Classification!="observed_scope"{t.Fatal("missing explicit segmentation semantics")}
}
func TestAnalyzeRejectsInvalidReport(t *testing.T){if _,err:=Analyze(discovery.Report{});err==nil{t.Fatal("expected invalid report rejection")}}

func TestAnalyzeRejectsDuplicateAndInvalidTargets(t *testing.T) {
 in:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"s4",Status:"completed",RequestedScopes:[]string{"10.0.0.0/24"},Targets:[]discovery.HostResult{{Address:"10.0.0.2"},{Address:"10.0.0.2"}}}
 if _,err:=Analyze(in);err==nil{t.Fatal("expected duplicate target rejection")}
 in.Targets=[]discovery.HostResult{{Address:"224.0.0.1"}}
 if _,err:=Analyze(in);err==nil{t.Fatal("expected multicast target rejection")}
}
func TestAnalyzeReportsSameAndNestedPrefixRelationships(t *testing.T) {
 in:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"s5",Status:"completed",RequestedScopes:[]string{"10.0.0.0/8","10.1.0.0/16"},Interfaces:[]discovery.InterfaceInfo{{Name:"eth0",Index:2,Addresses:[]discovery.InterfaceAddress{{Address:"10.1.0.1",Prefix:"10.1.0.0/16"}}}}}
 got,err:=Analyze(in);if err!=nil{t.Fatal(err)}
 if got.Summary.OverlappingPrefixes!=3{t.Fatalf("expected same-prefix and nested-prefix relationships (3), got %+v",got.Summary)}
}

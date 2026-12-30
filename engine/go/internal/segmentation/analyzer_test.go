package segmentation

import (
 "testing"
 "github.com/itswanheda/spectrascan/engine/go/internal/contracts"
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

func TestAnalyzePromotesOnlyMatchingDirectARPReplyToObservedL2Membership(t *testing.T) {
 in:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"s6",Status:"completed",RequestedScopes:[]string{"192.168.10.0/24"},Interfaces:[]discovery.InterfaceInfo{{Name:"eth0",Index:1,Addresses:[]discovery.InterfaceAddress{{Address:"192.168.10.2",Prefix:"192.168.10.0/24"}}}},Targets:[]discovery.HostResult{{Address:"192.168.10.25",Status:"responsive",MACAddress:"02:00:00:00:00:25",Evidence:[]contracts.EvidenceRecord{{Source:"spectrascan_go_discovery",Method:"arp_reply",Details:map[string]any{"interface":"eth0"}}}}}}
 got,err:=Analyze(in);if err!=nil{t.Fatal(err)}
 if got.Summary.ObservedL2Memberships!=1{t.Fatalf("expected one observed L2 membership, got %+v",got.Summary)}
 var found bool;for _,m:=range got.Memberships{if m.InterfaceName=="eth0"{found=true;if m.Classification!="observed"||m.EvidenceMethod!="arp_reply"||m.MACAddress!="02:00:00:00:00:25"{t.Fatalf("incorrect ARP provenance: %+v",m)}}}
 if !found{t.Fatal("expected interface membership")}
}
func TestAnalyzeDoesNotTreatNeighborCacheAsLiveL2Proof(t *testing.T) {
 in:=discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"s7",Status:"completed",RequestedScopes:[]string{"192.168.20.0/24"},Interfaces:[]discovery.InterfaceInfo{{Name:"eth0",Index:1,Addresses:[]discovery.InterfaceAddress{{Address:"192.168.20.2",Prefix:"192.168.20.0/24"}}}},Targets:[]discovery.HostResult{{Address:"192.168.20.25",Status:"neighbor_cache_only",MACAddress:"02:00:00:00:00:25",Evidence:[]contracts.EvidenceRecord{{Source:"operating_system_neighbor_table",Method:"neighbor_cache",Details:map[string]any{"proves_current_reachability":false}}}}}}
 got,err:=Analyze(in);if err!=nil{t.Fatal(err)}
 if got.Summary.ObservedL2Memberships!=0{t.Fatal("neighbor cache was incorrectly promoted to observed L2 reachability")}
 for _,m:=range got.Memberships{if m.Classification!="inferred"{t.Fatalf("unexpected membership classification: %+v",m)}}
}

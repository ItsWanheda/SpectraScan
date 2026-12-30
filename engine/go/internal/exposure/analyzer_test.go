package exposure

import (
 "testing"
 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)
func baseReport() discovery.Report {
 return discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"snap-1",Status:"completed",Targets:[]discovery.HostResult{{Address:"10.0.0.10",Hostname:"edge.example",DeviceProfile:discovery.DeviceProfile{DeviceType:"server",OSFamily:"unknown",Classification:"inferred"},TCPResponses:[]discovery.TCPResponse{{Port:443,State:"connected"},{Port:22,State:"refused"}},Services:[]discovery.ServiceObservation{{Port:443,Transport:"tcp",Service:"nginx",Fingerprint:"nginx/1.24.0",Confirmed:true,Confidence:"high",ExposureStatus:"unexpected",TLS:&discovery.TLSObservation{Version:"TLS1.2",Findings:[]string{"legacy_tls_version"}}}}}}}
}
func TestAnalyzeCorrelatesOnlyConfirmedExactServiceEvidence(t *testing.T){
 feed:=Feed{Version:"1.0",Vulnerabilities:[]Vulnerability{{CVE:"CVE-2024-12345",Product:"nginx",Version:"1.24.0",Severity:"high",Source:"approved-feed"}}}
 got,err:=Analyze(baseReport(),feed);if err!=nil{t.Fatal(err)}
 if got.Summary.ConfirmedServices!=1||got.Summary.UnexpectedServices!=1||got.Summary.VulnerabilityLeads!=1||got.Summary.TLSConfigurationFindings!=1||got.Summary.ConfirmedOpenPorts!=1{t.Fatalf("unexpected summary: %+v",got.Summary)}
 if got.Assets[0].AddressClass!="private"||got.Assets[0].ProfileClassification!="inferred"{t.Fatalf("address/profile provenance lost: %+v",got.Assets[0])}
 foundOpen:=false;for _,f:=range got.Findings{if f.Code=="open_tcp_port"{foundOpen=true};if f.Code=="suspected_version_correlation"&&(f.Classification!="inferred"||f.Confidence!=.65){t.Fatalf("bad vulnerability lead: %+v",f)}}
 if !foundOpen{t.Fatal("connected TCP port was not independently reported")}
}
func TestAnalyzeDoesNotGuessOrPromoteUnconfirmedServices(t *testing.T){
 r:=baseReport();r.Targets[0].Services[0].Confirmed=false;r.Targets[0].TCPResponses=nil
 got,err:=Analyze(r,Feed{Version:"1.0",Vulnerabilities:[]Vulnerability{{CVE:"CVE-2024-12345",Product:"nginx",Version:"1.24.0",Severity:"critical",Source:"feed"}}});if err!=nil{t.Fatal(err)}
 if got.Summary.ConfirmedServices!=0||got.Summary.VulnerabilityLeads!=0||len(got.Findings)!=0{t.Fatalf("unconfirmed service produced findings: %+v",got)}
}
func TestAnalyzeRequiresExactProductAndVersionBoundaries(t *testing.T){
 r:=baseReport();r.Targets[0].Services[0].Fingerprint="nginx/1.24.01"
 got,err:=Analyze(r,Feed{Version:"1.0",Vulnerabilities:[]Vulnerability{{CVE:"CVE-2024-12345",Product:"nginx",Version:"1.24.0",Severity:"high",Source:"feed"}}});if err!=nil{t.Fatal(err)}
 if got.Summary.VulnerabilityLeads!=0{t.Fatal("version prefix was incorrectly matched")}
}
func TestAnalyzeRejectsMalformedFeedAndReport(t *testing.T){
 if _,err:=Analyze(discovery.Report{},Feed{});err==nil{t.Fatal("expected invalid report rejection")}
 r:=baseReport();if _,err:=Analyze(r,Feed{Version:"2.0"});err==nil{t.Fatal("expected version rejection")}
 if _,err:=Analyze(r,Feed{Vulnerabilities:[]Vulnerability{{CVE:"not-cve",Product:"nginx",Version:"1.2",Source:"feed"}}});err==nil{t.Fatal("expected malformed CVE rejection")}
}
func TestAnalyzeDeterministicIDsAndOrdering(t *testing.T){
 feed:=Feed{Vulnerabilities:[]Vulnerability{{CVE:"CVE-2024-12345",Product:"nginx",Version:"1.24.0",Severity:"high",Source:"feed"}}}
 a,err:=Analyze(baseReport(),feed);if err!=nil{t.Fatal(err)};b,err:=Analyze(baseReport(),feed);if err!=nil{t.Fatal(err)}
 if len(a.Findings)!=len(b.Findings){t.Fatal("finding count changed")}
 for i:=range a.Findings{if a.Findings[i].ID!=b.Findings[i].ID{t.Fatal("finding IDs are not deterministic")}}
}

func TestAnalyzeRequiresConnectedPortForConfirmedService(t *testing.T) {
 report:=baseReport()
 report.Targets[0].TCPResponses=nil
 got,err:=Analyze(report,Feed{Version:"1.0"})
 if err!=nil{t.Fatal(err)}
 if got.Summary.ConfirmedServices!=0||len(got.Findings)!=0{t.Fatalf("service without connected port was trusted: %+v",got)}
}
func TestAnalyzeRejectsDuplicatePortEvidence(t *testing.T) {
 report:=baseReport()
 report.Targets[0].TCPResponses=append(report.Targets[0].TCPResponses,discovery.TCPResponse{Port:443,State:"connected"})
 if _,err:=Analyze(report,Feed{Version:"1.0"});err==nil{t.Fatal("expected duplicate port evidence rejection")}
}
func TestAnalyzeTLSFindingIDsIncludeDistinctEvidence(t *testing.T) {
 report:=baseReport()
 report.Targets[0].Services[0].TLS.Findings=[]string{"legacy_tls_version","weak_cipher"}
 got,err:=Analyze(report,Feed{Version:"1.0"})
 if err!=nil{t.Fatal(err)}
 ids:=map[string]bool{}
 for _,finding:=range got.Findings{if finding.Code=="tls_configuration_observation"{if ids[finding.ID]{t.Fatalf("TLS finding ID collision: %+v",finding)};ids[finding.ID]=true}}
 if len(ids)!=2{t.Fatalf("expected two distinct TLS findings, got %d",len(ids))}
}
func TestAnalyzeDeduplicatesIdenticalFeedRecords(t *testing.T) {
 report:=baseReport()
 row:=Vulnerability{CVE:"CVE-2024-12345",Product:"nginx",Version:"1.24.0",Severity:"high",Source:"feed"}
 got,err:=Analyze(report,Feed{Version:"1.0",Vulnerabilities:[]Vulnerability{row,row}})
 if err!=nil{t.Fatal(err)}
 if got.Summary.VulnerabilityLeads!=1{t.Fatalf("duplicate feed row produced duplicate lead: %+v",got.Summary)}
}

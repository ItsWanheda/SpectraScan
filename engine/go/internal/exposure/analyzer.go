// Package exposure builds a deterministic, evidence-preserving attack-surface
// projection from a completed Go discovery report and optional vulnerability feed.
package exposure

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "net/netip"
 "regexp"
 "sort"
 "strings"

 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)

const SchemaVersion = "spectrascan-go-exposure/1.1"
const MaxVulnerabilities = 100000
const MaxFindings = 100000
var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type Vulnerability struct { CVE string `json:"cve"`; Product string `json:"product"`; Version string `json:"version"`; Severity string `json:"severity"`; Source string `json:"source"` }
type Feed struct { Version string `json:"version"`; Vulnerabilities []Vulnerability `json:"vulnerabilities"` }
type Evidence struct { Source string `json:"source"`; Method string `json:"method"`; ObservedAt string `json:"observed_at,omitempty"`; Details map[string]any `json:"details"` }
type Finding struct {
 ID string `json:"id"`; Code string `json:"code"`; Classification string `json:"classification"`; Confidence float64 `json:"confidence"`
 Target string `json:"target"`; Port uint16 `json:"port,omitempty"`; Service string `json:"service,omitempty"`; CVE string `json:"cve,omitempty"`
 Severity string `json:"severity,omitempty"`; ExposureStatus string `json:"exposure_status,omitempty"`; Summary string `json:"summary"`; Evidence []Evidence `json:"evidence"`
}
type Asset struct {
 Address string `json:"address"`; Hostname string `json:"hostname,omitempty"`; AddressClass string `json:"address_class"`
 DeviceType string `json:"device_type,omitempty"`; OSFamily string `json:"os_family,omitempty"`; ProfileClassification string `json:"profile_classification,omitempty"`
 Classification string `json:"classification"`; ConfirmedOpenPorts int `json:"confirmed_open_ports"`; ConfirmedServices int `json:"confirmed_services"`; UnexpectedServices int `json:"unexpected_services"`
}
type Report struct { Schema string `json:"schema"`; SnapshotID string `json:"snapshot_id"`; Status string `json:"status"`; Assets []Asset `json:"assets"`; Findings []Finding `json:"findings"`; Summary Summary `json:"summary"`; Metadata Metadata `json:"metadata"` }
type Summary struct { Assets int `json:"assets"`; ConfirmedOpenPorts int `json:"confirmed_open_ports"`; ConfirmedServices int `json:"confirmed_services"`; UnexpectedServices int `json:"unexpected_services"`; TLSConfigurationFindings int `json:"tls_configuration_findings"`; VulnerabilityLeads int `json:"vulnerability_leads"`; UnmatchedVulnerabilities int `json:"unmatched_vulnerabilities"` }
type Metadata struct { Engine string `json:"engine"`; Correlation string `json:"correlation"`; Limitations []string `json:"limitations"` }

// Analyze is offline. A connected TCP socket is an observed open port even when
// service identification is unavailable. Refused ports are never reported open.
func Analyze(report discovery.Report, feed Feed) (Report,error) {
 if report.Schema!="spectrascan-discovery/1.0" || strings.TrimSpace(report.SnapshotID)=="" { return Report{},fmt.Errorf("a versioned SpectraScan discovery report is required") }
 if report.Status!="completed" && report.Status!="partial" { return Report{},fmt.Errorf("unsupported discovery status %q",report.Status) }
 if feed.Version!="" && feed.Version!="1.0" { return Report{},fmt.Errorf("unsupported vulnerability feed version %q",feed.Version) }
 if len(feed.Vulnerabilities)>MaxVulnerabilities { return Report{},fmt.Errorf("vulnerability feed exceeds %d records",MaxVulnerabilities) }
 out:=Report{Schema:SchemaVersion,SnapshotID:report.SnapshotID,Status:report.Status,Assets:[]Asset{},Findings:[]Finding{},Metadata:Metadata{Engine:"spectrascan-go-engine",Correlation:"exact product and version string match against confirmed service fingerprints only",Limitations:[]string{"Vulnerability matches are unverified leads, not confirmed vulnerabilities.","Address class describes the target address; it does not prove Internet reachability.","TCP connection results prove reachability only from the authorized scanner vantage point.","No exploit, credential test, packet capture, or remediation is performed.","Missing or ambiguous product/version evidence is not guessed."}}}
 rows:=make([]Vulnerability,0,len(feed.Vulnerabilities))
 seenFeed:=map[string]bool{}
 for i,v:=range feed.Vulnerabilities { v.CVE=strings.ToUpper(strings.TrimSpace(v.CVE));v.Product=strings.TrimSpace(v.Product);v.Version=strings.TrimSpace(v.Version);v.Severity=strings.ToLower(strings.TrimSpace(v.Severity));v.Source=strings.TrimSpace(v.Source)
  if !cvePattern.MatchString(v.CVE)||v.Product==""||len(v.Product)>200||v.Version==""||len(v.Version)>100||v.Source==""||len(v.Source)>300{return Report{},fmt.Errorf("vulnerability record %d has invalid CVE, product, version, or source",i)}
  switch v.Severity{case "critical","high","medium","low","unknown":default:return Report{},fmt.Errorf("vulnerability %s has unsupported severity",v.CVE)};key:=feedKey(v);if !seenFeed[key]{rows=append(rows,v);seenFeed[key]=true}
 }
 sort.Slice(rows,func(i,j int)bool{a,b:=rows[i],rows[j];if a.CVE!=b.CVE{return a.CVE<b.CVE};if a.Product!=b.Product{return a.Product<b.Product};return a.Version<b.Version})
 byProductVersion:=make(map[string]map[string][]Vulnerability)
 for _,v:=range rows{
  product:=strings.ToLower(v.Product);version:=strings.ToLower(v.Version)
  versions:=byProductVersion[product]
  if versions==nil{versions=make(map[string][]Vulnerability);byProductVersion[product]=versions}
  versions[version]=append(versions[version],v)
 }
 matched:=map[string]bool{}
 seenHosts:=map[string]bool{}
 for _,host:=range report.Targets { parsedAddress,err:=netip.ParseAddr(host.Address);if err!=nil{return Report{},fmt.Errorf("invalid target address %q",host.Address)};canonicalAddress:=parsedAddress.Unmap().String();if seenHosts[canonicalAddress]{return Report{},fmt.Errorf("duplicate target address %s",canonicalAddress)};seenHosts[canonicalAddress]=true
  connectedPorts:=map[uint16]bool{}
  seenPorts:=map[uint16]string{}
  for _,response:=range host.TCPResponses { if response.Port==0{return Report{},fmt.Errorf("target %s contains port zero",host.Address)};if response.State!="connected"&&response.State!="refused"{return Report{},fmt.Errorf("target %s has unsupported TCP state %q",host.Address,response.State)};if prior,ok:=seenPorts[response.Port];ok{return Report{},fmt.Errorf("target %s contains duplicate TCP observations for port %d (%s and %s)",host.Address,response.Port,prior,response.State)};seenPorts[response.Port]=response.State;if response.State=="connected"{connectedPorts[response.Port]=true} }
  asset:=Asset{Address:host.Address,Hostname:host.Hostname,AddressClass:classifyAddress(host.Address),Classification:"observed",DeviceType:host.DeviceProfile.DeviceType,OSFamily:host.DeviceProfile.OSFamily,ProfileClassification:"inferred"}
  for _,response:=range host.TCPResponses { if response.State!="connected"{continue};asset.ConfirmedOpenPorts++;out.Summary.ConfirmedOpenPorts++
   out.Findings=append(out.Findings,newFinding("open_tcp_port",host.Address,response.Port,"","","","not_evaluated","TCP connection succeeded from the authorized scanner vantage point.",[]Evidence{{Source:"spectrascan_go_discovery",Method:"tcp_connect_response",Details:map[string]any{"port":response.Port,"state":"connected","vantage":"authorized_scanner"}}}))
  }
  for _,svc:=range host.Services { if !svc.Confirmed{continue};if svc.Port==0||!connectedPorts[svc.Port]{continue};if svc.Transport!=""&&svc.Transport!="tcp"{continue};asset.ConfirmedServices++;out.Summary.ConfirmedServices++
   status:=svc.ExposureStatus;if status!="expected"&&status!="unexpected"{status="not_evaluated"}
   ev:=[]Evidence{{Source:"spectrascan_go_discovery",Method:"confirmed_service_fingerprint",Details:map[string]any{"address":host.Address,"port":svc.Port,"service":svc.Service,"fingerprint":svc.Fingerprint,"confidence":svc.Confidence}}}
   code,summary:="confirmed_service","Confirmed service response observed from the authorized validation runner."
   if status=="unexpected"{code="unexpected_service_exposure";summary="Confirmed service is absent from the supplied exact endpoint baseline.";asset.UnexpectedServices++;out.Summary.UnexpectedServices++}
   out.Findings=append(out.Findings,newFinding(code,host.Address,svc.Port,svc.Service,"","",status,summary,ev))
   if svc.TLS!=nil{for _,f:=range svc.TLS.Findings{if strings.TrimSpace(f)==""{continue};out.Findings=append(out.Findings,newFinding("tls_configuration_observation",host.Address,svc.Port,svc.Service,"","",status,"TLS configuration observation: "+f,[]Evidence{{Source:"spectrascan_go_discovery",Method:"tls_handshake",Details:map[string]any{"version":svc.TLS.Version,"cipher_suite":svc.TLS.CipherSuite,"chain_verified":svc.TLS.ChainVerified,"finding":f}}}));out.Summary.TLSConfigurationFindings++}}
   haystack:=strings.ToLower(svc.Service+" "+svc.Fingerprint)
   for product,versions:=range byProductVersion{
    if !containsExact(haystack,product){continue}
    for version,candidates:=range versions{
     if !containsExact(haystack,version){continue}
     for _,v:=range candidates{
      matched[feedKey(v)]=true
      out.Findings=append(out.Findings,newFinding("suspected_version_correlation",host.Address,svc.Port,svc.Service,v.CVE,v.Severity,status,"Confirmed fingerprint text matches supplied product/version text; CVE applicability is unverified.",[]Evidence{{Source:"spectrascan_go_discovery",Method:"confirmed_service_fingerprint",Details:map[string]any{"fingerprint":svc.Fingerprint,"port":svc.Port}},{Source:v.Source,Method:"exact_product_version_feed_match",Details:map[string]any{"cve":v.CVE,"product":v.Product,"version":v.Version,"severity":v.Severity}}}))
      out.Summary.VulnerabilityLeads++
     }
    }
   }
  }
  out.Assets=append(out.Assets,asset)
 }
 for _,v:=range rows{if !matched[feedKey(v)]{out.Summary.UnmatchedVulnerabilities++}}
 if len(out.Findings)>MaxFindings{return Report{},fmt.Errorf("exposure findings exceed %d",MaxFindings)}
 sort.Slice(out.Assets,func(i,j int)bool{return out.Assets[i].Address<out.Assets[j].Address})
 sort.Slice(out.Findings,func(i,j int)bool{a,b:=out.Findings[i],out.Findings[j];if a.Target!=b.Target{return a.Target<b.Target};if a.Port!=b.Port{return a.Port<b.Port};if a.Code!=b.Code{return a.Code<b.Code};return a.ID<b.ID})
 out.Summary.Assets=len(out.Assets);return out,nil
}
func classifyAddress(raw string)string{
 a,err:=netip.ParseAddr(raw);if err!=nil{return "invalid"}
 if a.IsLoopback(){return "loopback"};if a.IsPrivate(){return "private"};if a.IsLinkLocalUnicast(){return "link_local"};if a.IsMulticast(){return "multicast"};if a.IsUnspecified(){return "unspecified"}
 special:=[]string{"192.0.0.0/24","192.0.2.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","2001:db8::/32"}
 for _,rawPrefix:=range special{p,_:=netip.ParsePrefix(rawPrefix);if p.Contains(a){return "special_use"}}
 if a.IsGlobalUnicast(){return "global_unicast"};return "special_use"
}
func containsExact(haystack,needle string)bool{if needle==""{return false};start:=0;for{ i:=strings.Index(haystack[start:],needle);if i<0{return false};i+=start;left:=i==0||!isWord(haystack[i-1]);end:=i+len(needle);right:=end==len(haystack)||!isWord(haystack[end]);if left&&right{return true};start=i+1;if start>=len(haystack){return false}}}
func isWord(c byte)bool{return c>='a'&&c<='z'||c>='0'&&c<='9'||c=='_'||c=='.'||c=='-'}
func feedKey(v Vulnerability)string{return strings.Join([]string{v.CVE,v.Product,v.Version,v.Severity,v.Source},"\x00")}
func newFinding(code,target string,port uint16,service,cve,severity,status,summary string,evidence []Evidence)Finding{payload,_:=json.Marshal(evidence);sum:=sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s",code,target,port,service,cve,summary,string(payload))));confidence:=1.0;class:="observed";if code=="suspected_version_correlation"{confidence=.65;class="inferred"};return Finding{ID:"exposure:"+hex.EncodeToString(sum[:])[:24],Code:code,Classification:class,Confidence:confidence,Target:target,Port:port,Service:service,CVE:cve,Severity:severity,ExposureStatus:status,Summary:summary,Evidence:evidence}}

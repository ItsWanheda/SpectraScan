package discovery

import (
 "regexp"
 "sort"
 "strconv"
 "strings"
 "github.com/itswanheda/spectrascan/engine/go/internal/contracts"
)

// DeviceProfile is a conservative interpretation of collected host evidence.
// It is always inferred; banners and vendor attribution do not establish an
// authoritative asset type or operating system.
type DeviceProfile struct {
 SchemaVersion string `json:"schema_version"`
 DeviceType string `json:"device_type"`
 OSFamily string `json:"os_family"`
 Classification string `json:"classification"`
 Confidence float64 `json:"confidence"`
 OSConfidence float64 `json:"os_confidence"`
 Signals []string `json:"signals"`
 Evidence []contracts.EvidenceRecord `json:"evidence"`
}
type deviceRule struct { kind, pattern, signal string; weight float64 }
var deviceRules = []deviceRule{
 {"firewall", `(?i)firewall|palo alto|fortinet|fortigate|checkpoint|opnsense|pfsense`, "firewall_platform_fingerprint", .88},
 {"router", `(?i)routeros|cisco ios|juniper junos|mikrotik|\brouter\b|\bgateway\b`, "routing_platform_fingerprint", .86},
 {"switch", `(?i)catalyst|arubaos|procurve|ethernet switch|\bswitch\b`, "switch_platform_fingerprint", .84},
 {"access_point", `(?i)access.?point|wireless controller|ubiquiti|unifi|aironet|\bwlan\b`, "wireless_platform_fingerprint", .83},
 {"printer", `(?i)printer|\bipp\b|jetdirect|printer.?status|\bpjl\b`, "printing_protocol_fingerprint", .86},
 {"camera", `(?i)\bonvif\b|\brtsp\b|hikvision|dahua|axis communications|\bcamera\b`, "camera_protocol_fingerprint", .82},
 {"phone", `(?i)voip|sip phone|polycom|yealink|grandstream|\btelephone\b`, "voice_endpoint_fingerprint", .82},
 {"server", `(?i)\bserver\b|openssh|microsoft-iis|apache/|nginx/|postgresql|mysql|redis`, "server_service_fingerprint", .72},
 {"workstation", `(?i)windows workstation|desktop|laptop|workstation|smb workstation`, "workstation_fingerprint", .70},
}
var osRules = []struct{family, pattern, signal string; weight float64}{
 {"windows", `(?i)microsoft-iis|windows server|microsoft windows`, "windows_service_banner", .45},
 {"linux_unix", `(?i)ubuntu|debian|freebsd|linux`, "unix_service_banner", .38},
}

// BuildDeviceProfile is deterministic and performs no network I/O. Only
// confirmed service fingerprints are included in its input evidence.
func BuildDeviceProfile(host HostResult) DeviceProfile {
 p:=DeviceProfile{SchemaVersion:"1.0.0",DeviceType:"unknown",OSFamily:"unknown",Classification:"inferred",Signals:[]string{},Evidence:[]contracts.EvidenceRecord{}}
 parts:=[]string{host.Hostname,host.Vendor}
 for _,s:=range host.Services { if s.Confirmed { parts=append(parts,s.Service,s.Fingerprint) } }
 text:=strings.Join(parts," ")
 type candidate struct{kind string;score float64;signals []string}
 scores:=map[string]*candidate{}
 for _,rule:=range deviceRules {
  if regexp.MustCompile(rule.pattern).MatchString(text) {
   c:=scores[rule.kind];if c==nil{c=&candidate{kind:rule.kind};scores[rule.kind]=c}
   c.score+=rule.weight;c.signals=append(c.signals,rule.signal)
  }
 }
 lower:=strings.ToLower(text)
 if strings.Contains(lower,"ssh")&&(strings.Contains(lower,"http")||strings.Contains(lower,"https")) {
  c:=scores["server"];if c==nil{c=&candidate{kind:"server"};scores["server"]=c};c.score+=.15;c.signals=append(c.signals,"ssh_and_web_service_combination")
 }
 ranked:=make([]candidate,0,len(scores));for _,c:=range scores{ranked=append(ranked,*c)}
 sort.Slice(ranked,func(i,j int)bool{if ranked[i].score==ranked[j].score{return ranked[i].kind<ranked[j].kind};return ranked[i].score>ranked[j].score})
 if len(ranked)>0 {
  best:=ranked[0];confidence:=best.score
  if len(ranked)>1{confidence/=1+float64(len(ranked)-1)*.18};if confidence>.97{confidence=.97}
  if confidence>=.62&&(len(best.signals)>=2||best.score>=.82){p.DeviceType=best.kind;p.Confidence=roundProfile(confidence);p.Signals=append(p.Signals,best.signals...)}
 }
 windowsSignals,unixSignals:=[]string{},[]string{}
 for _,service:=range host.Services {
  if !service.Confirmed { continue }
  if regexp.MustCompile(osRules[0].pattern).MatchString(service.Fingerprint) { windowsSignals=append(windowsSignals,osRules[0].signal+":"+itoaPort(service.Port)) }
  if regexp.MustCompile(osRules[1].pattern).MatchString(service.Fingerprint) { unixSignals=append(unixSignals,osRules[1].signal+":"+itoaPort(service.Port)) }
 }
 if len(windowsSignals)>=2&&len(unixSignals)==0 { p.OSFamily="windows";p.OSConfidence=.76;p.Signals=append(p.Signals,windowsSignals...) }
 if len(unixSignals)>=2&&len(windowsSignals)==0 { p.OSFamily="linux_unix";p.OSConfidence=.76;p.Signals=append(p.Signals,unixSignals...) }
 sort.Strings(p.Signals);p.Signals=uniqueProfileSignals(p.Signals)
 if p.DeviceType!="unknown"||p.OSFamily!="unknown" {
  p.Evidence=append(p.Evidence,contracts.EvidenceRecord{Source:"spectrascan_go_device_intelligence",Method:"conservative_fingerprint_correlation",Details:map[string]any{"device_type":p.DeviceType,"os_family":p.OSFamily,"signals":p.Signals,"authoritative_identity":false}})
 }
 return p
}
func itoaPort(port uint16)string{return strconv.Itoa(int(port))}
func roundProfile(v float64)float64{return float64(int(v*100+.5))/100}
func uniqueProfileSignals(values []string)[]string{if len(values)==0{return []string{}};out:=values[:0];for _,v:=range values{if len(out)==0||out[len(out)-1]!=v{out=append(out,v)}};return out}

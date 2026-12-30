package discovery

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/itswanheda/spectrascan/engine/go/internal/contracts"
)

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
type deviceRule struct{kind string;matcher *regexp.Regexp;signal string;weight float64}

// Expressions are immutable and compiled once; the profile builder runs once
// for every discovered host and must not recompile the same patterns per host.
var deviceRules=[]deviceRule{
	{kind:"firewall",matcher:regexp.MustCompile("(?i)firewall|palo alto|fortinet|fortigate|checkpoint|opnsense|pfsense"),signal:"firewall_platform_fingerprint",weight:.88},
	{kind:"router",matcher:regexp.MustCompile("(?i)routeros|cisco ios|juniper junos|mikrotik|\\brouter\\b|\\bgateway\\b"),signal:"routing_platform_fingerprint",weight:.86},
	{kind:"switch",matcher:regexp.MustCompile("(?i)catalyst|arubaos|procurve|ethernet switch|\\bswitch\\b"),signal:"switch_platform_fingerprint",weight:.84},
	{kind:"access_point",matcher:regexp.MustCompile("(?i)access.?point|wireless controller|ubiquiti|unifi|aironet|\\bwlan\\b"),signal:"wireless_platform_fingerprint",weight:.83},
	{kind:"printer",matcher:regexp.MustCompile("(?i)printer|\\bipp\\b|jetdirect|printer.?status|\\bpjl\\b"),signal:"printing_protocol_fingerprint",weight:.86},
	{kind:"camera",matcher:regexp.MustCompile("(?i)\\bonvif\\b|\\brtsp\\b|hikvision|dahua|axis communications|\\bcamera\\b"),signal:"camera_protocol_fingerprint",weight:.82},
	{kind:"phone",matcher:regexp.MustCompile("(?i)voip|sip phone|polycom|yealink|grandstream|\\btelephone\\b"),signal:"voice_endpoint_fingerprint",weight:.82},
	{kind:"server",matcher:regexp.MustCompile("(?i)\\bserver\\b|openssh|microsoft-iis|apache/|nginx/|postgresql|mysql|redis"),signal:"server_service_fingerprint",weight:.72},
	{kind:"workstation",matcher:regexp.MustCompile("(?i)windows workstation|desktop|laptop|workstation|smb workstation"),signal:"workstation_fingerprint",weight:.70},
}
var osRules=[]struct{family string;matcher *regexp.Regexp;signal string;weight float64}{
	{family:"windows",matcher:regexp.MustCompile("(?i)microsoft-iis|windows server|microsoft windows"),signal:"windows_service_banner",weight:.45},
	{family:"linux_unix",matcher:regexp.MustCompile("(?i)ubuntu|debian|freebsd|linux"),signal:"unix_service_banner",weight:.38},
}

func BuildDeviceProfile(host HostResult) DeviceProfile {
	p:=DeviceProfile{SchemaVersion:"1.0.0",DeviceType:"unknown",OSFamily:"unknown",Classification:"inferred",Signals:[]string{},Evidence:[]contracts.EvidenceRecord{}}
	parts:=[]string{host.Hostname,host.Vendor}
	for _,service:=range host.Services{if service.Confirmed{parts=append(parts,service.Service,service.Fingerprint)}}
	text:=strings.Join(parts," ")
	type candidate struct{kind string;score float64;signals []string}
	scores:=map[string]*candidate{}
	for _,rule:=range deviceRules{
		if rule.matcher.MatchString(text){
			item:=scores[rule.kind]
			if item==nil{item=&candidate{kind:rule.kind};scores[rule.kind]=item}
			item.score+=rule.weight
			item.signals=append(item.signals,rule.signal)
		}
	}
	lower:=strings.ToLower(text)
	if strings.Contains(lower,"ssh")&&(strings.Contains(lower,"http")||strings.Contains(lower,"https")){
		item:=scores["server"];if item==nil{item=&candidate{kind:"server"};scores["server"]=item}
		item.score+=.15;item.signals=append(item.signals,"ssh_and_web_service_combination")
	}
	ranked:=make([]candidate,0,len(scores));for _,item:=range scores{ranked=append(ranked,*item)}
	sort.Slice(ranked,func(i,j int)bool{if ranked[i].score==ranked[j].score{return ranked[i].kind<ranked[j].kind};return ranked[i].score>ranked[j].score})
	if len(ranked)>0{
		best:=ranked[0];confidence:=best.score
		if len(ranked)>1{confidence/=1+float64(len(ranked)-1)*.18};if confidence>.97{confidence=.97}
		if confidence>=.62&&(len(best.signals)>=2||best.score>=.82){p.DeviceType=best.kind;p.Confidence=roundProfile(confidence);p.Signals=append(p.Signals,best.signals...)}
	}
	windowsSignals,unixSignals:=[]string{},[]string{}
	for _,service:=range host.Services{
		if !service.Confirmed{continue}
		if osRules[0].matcher.MatchString(service.Fingerprint){windowsSignals=append(windowsSignals,osRules[0].signal+":"+itoaPort(service.Port))}
		if osRules[1].matcher.MatchString(service.Fingerprint){unixSignals=append(unixSignals,osRules[1].signal+":"+itoaPort(service.Port))}
	}
	if len(windowsSignals)>=2&&len(unixSignals)==0{p.OSFamily="windows";p.OSConfidence=.76;p.Signals=append(p.Signals,windowsSignals...)}
	if len(unixSignals)>=2&&len(windowsSignals)==0{p.OSFamily="linux_unix";p.OSConfidence=.76;p.Signals=append(p.Signals,unixSignals...)}
	sort.Strings(p.Signals);p.Signals=uniqueProfileSignals(p.Signals)
	if p.DeviceType!="unknown"||p.OSFamily!="unknown"{p.Evidence=append(p.Evidence,contracts.EvidenceRecord{Source:"spectrascan_go_device_intelligence",Method:"conservative_fingerprint_correlation",Details:map[string]any{"device_type":p.DeviceType,"os_family":p.OSFamily,"signals":p.Signals,"authoritative_identity":false}})}
	return p
}
func itoaPort(port uint16)string{return strconv.Itoa(int(port))}
func roundProfile(value float64)float64{return float64(int(value*100+.5))/100}
func uniqueProfileSignals(values []string)[]string{
	if len(values)==0{return []string{}}
	out:=values[:0];for _,value:=range values{if len(out)==0||out[len(out)-1]!=value{out=append(out,value)}}
	return out
}

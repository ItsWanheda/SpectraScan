package discovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/itswanheda/spectrascan/engine/go/internal/buildinfo"
	"github.com/itswanheda/spectrascan/engine/go/internal/contracts"
)

type Resolver interface { LookupAddr(context.Context,string)([]string,error) }
type SystemResolver struct{}
func (SystemResolver) LookupAddr(ctx context.Context,address string)([]string,error) { return net.DefaultResolver.LookupAddr(ctx,address) }

type TCPResponse struct { Port uint16 `json:"port"`; State string `json:"state"` }
type ServiceObservation struct { Port uint16 `json:"port"`; Transport string `json:"transport"`; Service string `json:"service,omitempty"`; Fingerprint string `json:"fingerprint,omitempty"`; Confidence string `json:"confidence"`; Confirmed bool `json:"confirmed"`; TLS *TLSObservation `json:"tls,omitempty"`; ExposureStatus string `json:"exposure_status"` }
type TLSObservation struct { Version string `json:"version"`; CipherSuite string `json:"cipher_suite"`; ServerName string `json:"server_name,omitempty"`; CertificateSubject string `json:"certificate_subject,omitempty"`; CertificateIssuer string `json:"certificate_issuer,omitempty"`; NotBefore time.Time `json:"not_before,omitempty"`; NotAfter time.Time `json:"not_after,omitempty"`; SANCount int `json:"san_count"`; ChainVerified bool `json:"chain_verified"`; VerificationError string `json:"verification_error,omitempty"`; Findings []string `json:"findings"` }
type ServiceIdentifier interface { Identify(context.Context,string,uint16,time.Duration) ServiceObservation }
type SystemServiceIdentifier struct{}
type HostResult struct {
	Address string `json:"address"`
	Status string `json:"status"`
	Methods []string `json:"methods"`
	Hostname string `json:"hostname,omitempty"`
	MACAddress string `json:"mac_address,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	TCPResponses []TCPResponse `json:"tcp_responses"`
 Services []ServiceObservation `json:"services"`
 DeviceProfile DeviceProfile `json:"device_profile"`
	Evidence []contracts.EvidenceRecord `json:"evidence"`
}
type AuthorizationSummary struct {
	AuthorizedBy string `json:"authorized_by"`
	Ticket string `json:"ticket"`
	Purpose string `json:"purpose"`
	ExpiresAt time.Time `json:"expires_at"`
	ApprovedNetworks []string `json:"approved_networks"`
}
type TopologySchema struct { Name string `json:"name"`; Version string `json:"version"` }
type TopologyNode struct {
	ID string `json:"id"`
	Kind string `json:"kind"`
	Label string `json:"label"`
	Classification string `json:"classification"`
	Confidence *float64 `json:"confidence"`
	Identity string `json:"identity"`
	Evidence []contracts.EvidenceRecord `json:"evidence"`
	Attributes map[string]any `json:"attributes"`
}
type Topology struct {
	TopologySchema TopologySchema `json:"topology_schema"`
	SnapshotID string `json:"snapshot_id"`
	Nodes []TopologyNode `json:"nodes"`
	Edges []any `json:"edges"`
	Metadata map[string]any `json:"metadata"`
}
type Report struct {
	Schema string `json:"schema"`
	EngineVersion string `json:"engine_version"`
	Status string `json:"status"`
	SnapshotID string `json:"snapshot_id"`
	StartedAt time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
	Authorization AuthorizationSummary `json:"authorization"`
	RequestedScopes []string `json:"requested_scopes"`
	Targets []HostResult `json:"targets"`
	Interfaces []InterfaceInfo `json:"interfaces"`
	Warnings []string `json:"warnings"`
	Topology Topology `json:"topology"`
	Events []NetworkEvent `json:"events"`
	EventsTruncated bool `json:"events_truncated"`
}
type Options struct {
	MaxTargets int
	Workers int
	QueueSize int
	Timeout time.Duration
	RatePerSecond float64
	Burst int
	TCPPorts []uint16
	EnableICMP bool
	EnableARP bool
	EnableNeighborCache bool
	EnableReverseDNS bool
 EnableServiceIdentification bool
}
func DefaultOptions() Options {
	return Options{MaxTargets:4096,Workers:32,QueueSize:128,Timeout:750*time.Millisecond,RatePerSecond:20,Burst:5,TCPPorts:[]uint16{443,80},EnableICMP:true,EnableARP:true,EnableNeighborCache:true,EnableReverseDNS:true,EnableServiceIdentification:false}
}
func (o Options) Validate() error {
	if o.MaxTargets<1||o.MaxTargets>4096{return fmt.Errorf("max targets must be between 1 and 4096")}
	if o.Workers<1||o.Workers>256{return fmt.Errorf("workers must be between 1 and 256")}
	if o.QueueSize<0||o.QueueSize>4096{return fmt.Errorf("queue size must be between 0 and 4096")}
	if err:=validateProbeTimeout(o.Timeout);err!=nil{return err}
	if math.IsNaN(o.RatePerSecond)||math.IsInf(o.RatePerSecond,0)||o.RatePerSecond<0.1||o.RatePerSecond>1000{return fmt.Errorf("rate must be a finite value between 0.1 and 1000 probes per second")}
	if o.Burst<1||o.Burst>100{return fmt.Errorf("burst must be between 1 and 100")}
	if len(o.TCPPorts)>8{return fmt.Errorf("at most 8 TCP reachability ports may be configured")}
	seen:=map[uint16]struct{}{}
	for _,port:=range o.TCPPorts {if port==0{return fmt.Errorf("TCP ports must be between 1 and 65535")};if _,ok:=seen[port];ok{return fmt.Errorf("duplicate TCP port %d",port)};seen[port]=struct{}{}}
	if !o.EnableICMP&&!o.EnableARP&&!o.EnableNeighborCache&&len(o.TCPPorts)==0{return fmt.Errorf("at least one discovery signal must be enabled")}
	return nil
}
type Dependencies struct { Prober Prober; ARP ARPProber; Neighbors NeighborSource; Interfaces InterfaceSource; Resolver Resolver; Services ServiceIdentifier; ServicePolicy *ServicePolicy; Clock func()time.Time }
type Scanner struct { options Options; prober Prober; arp ARPProber; neighbors NeighborSource; interfaces InterfaceSource; resolver Resolver; services ServiceIdentifier; servicePolicy *ServicePolicy; clock func()time.Time }
func NewScanner(options Options,dependencies Dependencies)(*Scanner,error) {
	if err:=options.Validate();err!=nil{return nil,err}
	if dependencies.Prober==nil{dependencies.Prober=SystemProber{}}
	if dependencies.ARP==nil{dependencies.ARP=SystemARPProber{}}
	if dependencies.Neighbors==nil{dependencies.Neighbors=SystemNeighborSource{}}
	if dependencies.Interfaces==nil{dependencies.Interfaces=SystemInterfaceSource{}}
	if dependencies.Resolver==nil{dependencies.Resolver=SystemResolver{}}
 if dependencies.Services==nil{dependencies.Services=SystemServiceIdentifier{}}
	if dependencies.Clock==nil{dependencies.Clock=time.Now}
	return &Scanner{options:options,prober:dependencies.Prober,arp:dependencies.ARP,neighbors:dependencies.Neighbors,interfaces:dependencies.Interfaces,resolver:dependencies.Resolver,services:dependencies.Services,servicePolicy:dependencies.ServicePolicy,clock:dependencies.Clock},nil
}

type tokenBucket struct { tokens chan struct{}; stop chan struct{}; done chan struct{}; once sync.Once }
func newTokenBucket(rate float64,burst int)*tokenBucket {
	b:=&tokenBucket{tokens:make(chan struct{},burst),stop:make(chan struct{}),done:make(chan struct{})}
	for i:=0;i<burst;i++{b.tokens<-struct{}{}}
	interval:=time.Duration(float64(time.Second)/rate);if interval<time.Millisecond{interval=time.Millisecond}
	go func(){defer close(b.done);ticker:=time.NewTicker(interval);defer ticker.Stop();for{select{case<-b.stop:return;case<-ticker.C:select{case b.tokens<-struct{}{}:default:}}}}()
	return b
}
func(b *tokenBucket)Wait(ctx context.Context)error{
 if ctx==nil{return fmt.Errorf("probe context is required")}
 select{case<-ctx.Done():return ctx.Err();case<-b.tokens:if err:=ctx.Err();err!=nil{return err};return nil}
}
func(b *tokenBucket)Close(){b.once.Do(func(){close(b.stop);<-b.done})}

func(s *Scanner)Discover(ctx context.Context,approval AuthorizationFile,requested []string,oui *OUIDatabase)(Report,error) {
	if ctx==nil{return Report{},fmt.Errorf("discovery context is required")}
	started:=s.clock().UTC()
	scopes,targets,err:=ExpandAuthorizedScope(approval,requested,s.options.MaxTargets,started);if err!=nil{return Report{},err}
	scanCtx,cancel:=context.WithDeadline(ctx,approval.ExpiresAt);defer cancel()
	snapshotID,err:=newSnapshotID(started);if err!=nil{return Report{},err}
	report:=Report{Schema:"spectrascan-discovery/1.0",EngineVersion:buildinfo.Version,Status:"completed",SnapshotID:snapshotID,StartedAt:started,
		Authorization:AuthorizationSummary{AuthorizedBy:approval.AuthorizedBy,Ticket:approval.Ticket,Purpose:approval.Purpose,ExpiresAt:approval.ExpiresAt.UTC(),ApprovedNetworks:append([]string(nil),approval.Networks...)},
		RequestedScopes:scopes,Targets:make([]HostResult,len(targets)),Interfaces:[]InterfaceInfo{},Warnings:[]string{}}
	rawInterfaces,interfaceErr:=s.interfaces.Collect()
	if interfaceErr!=nil{report.Warnings=append(report.Warnings,"interface inventory unavailable: "+interfaceErr.Error())}else{report.Interfaces=FilterInterfacesByScope(rawInterfaces,scopes)}
	bucket:=newTokenBucket(s.options.RatePerSecond,s.options.Burst);defer bucket.Close()
	workerCount:=s.options.Workers;if workerCount>len(targets){workerCount=len(targets)}
	queueSize:=s.options.QueueSize;if queueSize>len(targets){queueSize=len(targets)}
	type discoveryJob struct{index int;address,arpInterface string}
	type discoveryResult struct{index int;host HostResult}
	jobs:=make(chan discoveryJob,queueSize);results:=make(chan discoveryResult,len(targets))
	var workers sync.WaitGroup
	for i:=0;i<workerCount;i++{workers.Add(1);go func(){defer workers.Done();for job:=range jobs{if scanCtx.Err()!=nil{continue};results<-discoveryResult{index:job.index,host:s.probeHost(scanCtx,job.address,job.arpInterface,bucket)}}}()}
dis:
	for index,address:=range targets{arpInterface:="";if s.options.EnableARP{arpInterface=localInterfaceForTarget(address,report.Interfaces)};select{case<-scanCtx.Done():break dis;case jobs<-discoveryJob{index:index,address:address,arpInterface:arpInterface}:}}
	close(jobs);workers.Wait();close(results)
	for item:=range results{report.Targets[item.index]=item.host}
	for index,address:=range targets{if report.Targets[index].Address==""{report.Targets[index]=HostResult{Address:address,Status:"not_attempted",Methods:[]string{},TCPResponses:[]TCPResponse{},Services:[]ServiceObservation{},Evidence:[]contracts.EvidenceRecord{}}}}
	arpUnavailable:=false
	for _,item:=range report.Targets{if contains(item.Methods,"arp_unavailable"){arpUnavailable=true;break}}
	if arpUnavailable{report.Warnings=append(report.Warnings,"active ARP was unavailable for one or more local targets; check arping installation and interface permissions")}
	if s.options.EnableNeighborCache&&scanCtx.Err()==nil{
		neighbors,neighborErr:=s.neighbors.Lookup(scanCtx,targets)
		if neighborErr!=nil{report.Warnings=append(report.Warnings,"neighbor cache unavailable: "+neighborErr.Error())}else{
			for i:=range report.Targets{mac:=NormalizeMAC(neighbors[report.Targets[i].Address]);if mac==""{continue};item:=&report.Targets[i];item.MACAddress=mac;item.Vendor=oui.Lookup(mac)
				if item.Status=="no_response_observed"{item.Status="neighbor_cache_only"}
				item.Methods=appendUnique(item.Methods,"neighbor_cache")
				item.Evidence=append(item.Evidence,contracts.EvidenceRecord{Source:"operating_system_neighbor_table",Method:"neighbor_cache",ObservedAt:s.clock().UTC().Format(time.RFC3339Nano),Details:map[string]any{"mac_address":mac,"freshness":"unknown","proves_current_reachability":false}})
			}
		}
	}
	if s.options.EnableReverseDNS&&scanCtx.Err()==nil{s.enrichReverseDNS(scanCtx,report.Targets)}
	if err:=scanCtx.Err();err!=nil{report.Status="partial"}
	report.CompletedAt=s.clock().UTC()
 for i:=range report.Targets {
  report.Targets[i].DeviceProfile=BuildDeviceProfile(report.Targets[i])
  for j:=range report.Targets[i].DeviceProfile.Evidence { report.Targets[i].DeviceProfile.Evidence[j].ObservedAt=s.clock().UTC().Format(time.RFC3339Nano) }
 }
 report.Events,report.EventsTruncated=buildEvents(report,MaxReportEvents)
 if report.EventsTruncated { report.Warnings=append(report.Warnings,"event timeline reached its configured safety cap; events_truncated is true") }
 report.Topology=buildTopology(report)
	if err:=scanCtx.Err();err!=nil{return report,err}
	return report,nil
}

func (s *Scanner) enrichReverseDNS(ctx context.Context, targets []HostResult) {
	workerCount:=s.options.Workers
	if workerCount>len(targets){workerCount=len(targets)}
	if workerCount<1{return}
	jobs:=make(chan int)
	var workers sync.WaitGroup
	for i:=0;i<workerCount;i++{
		workers.Add(1)
		go func(){
			defer workers.Done()
			for index:=range jobs{
				if ctx.Err()!=nil{continue}
				item:=&targets[index]
				if item.Status!="responsive"&&item.Status!="neighbor_cache_only"{continue}
				lookupCtx,lookupCancel:=context.WithTimeout(ctx,s.options.Timeout)
				names,lookupErr:=s.resolver.LookupAddr(lookupCtx,item.Address)
				lookupCancel()
				if lookupErr!=nil||len(names)==0{continue}
				name:=names[0]
				for _,candidate:=range names[1:]{if candidate<name{name=candidate}}
				hostname:=strings.TrimSuffix(strings.TrimSpace(name),".")
				if hostname==""||len(hostname)>253||strings.ContainsAny(hostname,"\r\n\x00"){continue}
				item.Hostname=hostname
				item.Evidence=append(item.Evidence,contracts.EvidenceRecord{Source:"system_dns_resolver",Method:"reverse_dns_ptr",ObservedAt:s.clock().UTC().Format(time.RFC3339Nano),Details:map[string]any{"hostname":hostname,"authoritative_asset_identity":false}})
				item.Methods=appendUnique(item.Methods,"reverse_dns_ptr")
			}
		}()
	}
dispatch:
	for index:=range targets{
		status:=targets[index].Status
		if status!="responsive"&&status!="neighbor_cache_only"{continue}
		select{case<-ctx.Done():break dispatch;case jobs<-index:}
	}
	close(jobs)
	workers.Wait()
}

func(s *Scanner)probeHost(ctx context.Context,address,arpInterface string,bucket *tokenBucket)HostResult{
	result:=HostResult{Address:address,Status:"no_response_observed",Methods:[]string{},TCPResponses:[]TCPResponse{},Services:[]ServiceObservation{},Evidence:[]contracts.EvidenceRecord{}}
	active:=false
	addEvidence:=func(method string,details map[string]any){result.Methods=appendUnique(result.Methods,method);result.Evidence=append(result.Evidence,contracts.EvidenceRecord{Source:"spectrascan_go_discovery",Method:method,ObservedAt:s.clock().UTC().Format(time.RFC3339Nano),Details:details})}
	if s.options.EnableARP&&arpInterface!=""&&ctx.Err()==nil{if validateARPInterfaceName(arpInterface)==nil&&bucket.Wait(ctx)==nil{outcome:=s.arp.Probe(ctx,address,arpInterface,s.options.Timeout);if outcome.Status==ProbeResponded{active=true;addEvidence("arp_reply",map[string]any{"interface":arpInterface,"outcome":"reply"})}else if outcome.Status==ProbeUnavailable{result.Methods=appendUnique(result.Methods,"arp_unavailable")}}}
	if s.options.EnableICMP&&ctx.Err()==nil{if bucket.Wait(ctx)==nil{outcome:=s.prober.ICMPEcho(ctx,address,s.options.Timeout);if outcome.Status==ProbeResponded{active=true;addEvidence("icmp_echo",map[string]any{"outcome":"echo_reply"})};if outcome.Status==ProbeUnavailable{result.Methods=appendUnique(result.Methods,"icmp_unavailable")}}}
	for _,port:=range s.options.TCPPorts{if ctx.Err()!=nil{break};if bucket.Wait(ctx)!=nil{break};outcome:=s.prober.TCPConnect(ctx,address,port,s.options.Timeout)
		switch outcome.Status{case ProbeResponded:active=true;result.TCPResponses=append(result.TCPResponses,TCPResponse{Port:port,State:"connected"});addEvidence("tcp_connect_response",map[string]any{"port":port,"outcome":"connected"})
		case ProbeRefused:active=true;result.TCPResponses=append(result.TCPResponses,TCPResponse{Port:port,State:"refused"});addEvidence("tcp_connect_response",map[string]any{"port":port,"outcome":"refused"})}
	}
	if active{result.Status="responsive"}
	if s.options.EnableServiceIdentification && ctx.Err()==nil {
		for _,response:=range result.TCPResponses {
			if response.State!="connected" || ctx.Err()!=nil { continue }
			if bucket.Wait(ctx)!=nil { break }; observation:=s.services.Identify(ctx,address,response.Port,s.options.Timeout)
			if observation.Port==0 { observation.Port=response.Port }
			if observation.Transport=="" { observation.Transport="tcp" }
 if observation.Confirmed { observation.ExposureStatus=s.servicePolicy.Evaluate(address,response.Port) } else { observation.ExposureStatus="not_evaluated" }
			result.Services=append(result.Services,observation)
			if observation.Confirmed { addEvidence("service_fingerprint",map[string]any{"port":response.Port,"service":observation.Service,"fingerprint":observation.Fingerprint,"confidence":observation.Confidence,"confirmed":true}) }
			if observation.TLS!=nil { addEvidence("tls_handshake",map[string]any{"port":response.Port,"version":observation.TLS.Version,"cipher_suite":observation.TLS.CipherSuite,"certificate_chain_verified":observation.TLS.ChainVerified,"verification_error":observation.TLS.VerificationError,"findings":observation.TLS.Findings}) }
		}
	}
	return result
}
func buildTopology(report Report)Topology{
	nodes:=make([]TopologyNode,0)
	for _,item:=range report.Targets{if item.Status!="responsive"&&item.Status!="neighbor_cache_only"{continue}
		sum:=sha256.Sum256([]byte("host\x00"+strings.ToLower(item.Address)));label:=item.Hostname;if label==""{label=item.Address}
		attributes:=map[string]any{"address":item.Address,"discovery_status":item.Status,"methods":item.Methods,"tcp_responses":item.TCPResponses,"services":item.Services,"device_profile":item.DeviceProfile}
		if item.MACAddress!=""{attributes["mac_address"]=item.MACAddress};if item.Vendor!=""{attributes["vendor"]=item.Vendor}
		nodes=append(nodes,TopologyNode{ID:"host:"+hex.EncodeToString(sum[:])[:24],Kind:"host",Label:label,Classification:"observed",Identity:item.Address,Evidence:item.Evidence,Attributes:attributes})
	}
	sort.Slice(nodes,func(i,j int)bool{return nodes[i].ID<nodes[j].ID})
	return Topology{TopologySchema:TopologySchema{Name:"spectrascan-network-topology",Version:"1.0.0"},SnapshotID:report.SnapshotID,Nodes:nodes,Edges:[]any{},Metadata:map[string]any{"collector":"spectrascan-go-engine","engine_version":report.EngineVersion,"discovery_status":report.Status,"scope":report.RequestedScopes}}
}
func newSnapshotID(now time.Time)(string,error){random:=make([]byte,6);if _,err:=rand.Read(random);err!=nil{return "",fmt.Errorf("generate snapshot id: %w",err)};return "go-"+now.UTC().Format("20060102T150405.000000000")+"-"+hex.EncodeToString(random),nil}
func appendUnique(values []string,value string)[]string{for _,old:=range values{if old==value{return values}};return append(values,value)}

func contains(values []string, value string) bool {
 for _, item := range values { if item == value { return true } }
 return false
}

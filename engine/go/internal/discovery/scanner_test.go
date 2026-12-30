package discovery

import (
	"context"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/itswanheda/spectrascan/engine/go/internal/contracts"
)

type fakeProber struct { icmp map[string]ProbeResult; tcp map[string]ProbeResult }
func(f fakeProber)ICMPEcho(_ context.Context,address string,_ time.Duration)ProbeResult{if v,ok:=f.icmp[address];ok{return v};return ProbeResult{Status:ProbeNoResponse}}
func(f fakeProber)TCPConnect(_ context.Context,address string,port uint16,_ time.Duration)ProbeResult{if v,ok:=f.tcp[address+":"+strconv.Itoa(int(port))];ok{return v};return ProbeResult{Status:ProbeNoResponse}}
type fakeARP struct{ mu sync.Mutex; calls []string }
func(f *fakeARP)Probe(_ context.Context,address,iface string,_ time.Duration)ProbeResult{f.mu.Lock();defer f.mu.Unlock();f.calls=append(f.calls,address+"@"+iface);if address=="192.0.2.2"{return ProbeResult{Status:ProbeResponded}};return ProbeResult{Status:ProbeNoResponse}}
type fakeNeighbors map[string]string
func(f fakeNeighbors)Lookup(context.Context,[]string)(map[string]string,error){return f,nil}
type fakeInterfaces struct{items []InterfaceInfo}
func(f fakeInterfaces)Collect()([]InterfaceInfo,error){return f.items,nil}
type fakeResolver map[string][]string
func(f fakeResolver)LookupAddr(_ context.Context,address string)([]string,error){return f[address],nil}

func scannerForTest(t *testing.T,prober Prober,neighbors NeighborSource,resolver Resolver)(*Scanner,AuthorizationFile){
	t.Helper()
	options:=DefaultOptions();options.Workers=3;options.QueueSize=2;options.RatePerSecond=1000;options.Burst=100;options.Timeout=100*time.Millisecond
	scanner,err:=NewScanner(options,Dependencies{
		Prober:prober,Neighbors:neighbors,
		Interfaces:fakeInterfaces{items:[]InterfaceInfo{{Name:"lab0",Index:1,Addresses:[]InterfaceAddress{{Address:"192.0.2.10",Prefix:"192.0.2.0/24"}}}}},
		Resolver:resolver,Clock:func()time.Time{return time.Date(2030,1,1,0,0,0,0,time.UTC)},
	})
	if err!=nil{t.Fatal(err)}
	return scanner,validApproval()
}

func TestScannerProducesEvidenceBackedResultsAndCanonicalTopology(t *testing.T){
	prober:=fakeProber{icmp:map[string]ProbeResult{"192.0.2.1":{Status:ProbeResponded}},tcp:map[string]ProbeResult{"192.0.2.3:80":{Status:ProbeRefused}}}
	neighbors:=fakeNeighbors{"192.0.2.2":"00:11:22:33:44:55","192.0.2.4":"AA-BB-CC-DD-EE-FF"}
	resolver:=fakeResolver{"192.0.2.1":{"node-one.example."}}
	scanner,approval:=scannerForTest(t,prober,neighbors,resolver)
	oui:=&OUIDatabase{vendors:map[string]string{"001122":"Example Vendor"}}
	report,err:=scanner.Discover(context.Background(),approval,[]string{"192.0.2.0/29"},oui)
	if err!=nil{t.Fatal(err)}
	if report.Status!="completed"{t.Fatalf("status=%s",report.Status)}
	if len(report.Targets)!=6{t.Fatalf("targets=%d",len(report.Targets))}
	statuses:=map[string]string{}
	for _,item:=range report.Targets{statuses[item.Address]=item.Status}
	if statuses["192.0.2.1"]!="responsive"{t.Fatalf("ICMP status=%s",statuses["192.0.2.1"])}
	if statuses["192.0.2.2"]!="neighbor_cache_only"{t.Fatalf("cache status=%s",statuses["192.0.2.2"])}
	if statuses["192.0.2.3"]!="responsive"{t.Fatalf("TCP refusal should prove response, status=%s",statuses["192.0.2.3"])}
	if statuses["192.0.2.5"]!="no_response_observed"{t.Fatalf("timeout became %s",statuses["192.0.2.5"])}
	if len(report.Topology.Nodes)!=4{t.Fatalf("topology nodes=%d, want 4",len(report.Topology.Nodes))}
	for _,node:=range report.Topology.Nodes{
  if node.Classification!="observed"||len(node.Evidence)==0{t.Fatalf("node lacks provenance: %+v",node)}
  profile,ok:=node.Attributes["device_profile"].(DeviceProfile)
  if !ok||profile.SchemaVersion!="1.0.0"||profile.Classification!="inferred"{t.Fatalf("topology node lacks K4 profile: %#v",node.Attributes["device_profile"])}
 }
 for _,target:=range report.Targets{if target.DeviceProfile.SchemaVersion!="1.0.0"||target.DeviceProfile.DeviceType!="unknown"{t.Fatalf("unexpected conservative profile for fixture: %#v",target.DeviceProfile)}}
	var cacheOnly HostResult
	for _,item:=range report.Targets{if item.Address=="192.0.2.2"{cacheOnly=item}}
	if len(cacheOnly.Evidence)==0||cacheOnly.Evidence[0].Source!="operating_system_neighbor_table"{t.Fatalf("neighbor evidence missing: %+v",cacheOnly.Evidence)}
	if cacheOnly.Vendor!="Example Vendor"{t.Fatalf("vendor=%s",cacheOnly.Vendor)}
	if report.Topology.TopologySchema.Version!="1.0.0"{t.Fatalf("schema=%s",report.Topology.TopologySchema.Version)}
 if len(report.Events)==0{t.Fatal("evidence-backed timeline is empty")}
 for i,event:=range report.Events{
  if event.EventID==""||event.SnapshotID!=report.SnapshotID||event.Target==""||len(event.Evidence)==0{t.Fatalf("invalid event: %#v",event)}
  if event.Classification!=contracts.Observed&&event.Classification!=contracts.Inferred{t.Fatalf("invalid event classification: %s",event.Classification)}
  if event.Sequence!=uint64(i+1){t.Fatalf("event sequence=%d at index %d",event.Sequence,i)}
  if i>0&&report.Events[i-1].ObservedAt.After(event.ObservedAt){t.Fatal("events are not chronologically ordered")}
 }
	if report.Interfaces[0].Name!="lab0"{t.Fatalf("scope interface filter failed: %+v",report.Interfaces)}
	if statuses["192.0.2.4"]!="neighbor_cache_only"{t.Fatalf("second cache status=%s",statuses["192.0.2.4"])}
}

type blockingProber struct{started chan struct{}}
func(p blockingProber)ICMPEcho(ctx context.Context,_ string,_ time.Duration)ProbeResult{select{case p.started<-struct{}{}:default:};<-ctx.Done();return ProbeResult{Status:ProbeNoResponse}}
func(p blockingProber)TCPConnect(ctx context.Context,_ string,_ uint16,_ time.Duration)ProbeResult{<-ctx.Done();return ProbeResult{Status:ProbeNoResponse}}
type emptyNeighbors struct{}
func(emptyNeighbors)Lookup(context.Context,[]string)(map[string]string,error){return map[string]string{},nil}

func TestCancellationPreservesPartialAndUnattemptedTargets(t *testing.T){
	started:=make(chan struct{},1)
	options:=DefaultOptions();options.Workers=1;options.QueueSize=0;options.RatePerSecond=1000;options.Burst=10;options.EnableNeighborCache=false;options.EnableReverseDNS=false;options.TCPPorts=nil
	scanner,err:=NewScanner(options,Dependencies{Prober:blockingProber{started:started},Neighbors:emptyNeighbors{},Interfaces:fakeInterfaces{},Resolver:fakeResolver{},Clock:func()time.Time{return time.Date(2030,1,1,0,0,0,0,time.UTC)}})
	if err!=nil{t.Fatal(err)}
	ctx,cancel:=context.WithCancel(context.Background())
	type output struct{report Report;err error}
	done:=make(chan output,1)
	go func(){report,discoverErr:=scanner.Discover(ctx,validApproval(),[]string{"192.0.2.0/29"},nil);done<-output{report,discoverErr}}()
	<-started;cancel()
	got:=<-done
	if !errors.Is(got.err,context.Canceled){t.Fatalf("error=%v",got.err)}
	if got.report.Status!="partial"||len(got.report.Targets)!=6{t.Fatalf("partial report incomplete: status=%s targets=%d",got.report.Status,len(got.report.Targets))}
	notAttempted:=0
	for _,item:=range got.report.Targets{if item.Status=="not_attempted"{notAttempted++}}
	if notAttempted==0{t.Fatal("cancellation did not preserve not-attempted targets")}
}

func TestARPProbesOnlyDirectlyConnectedApprovedIPv4Targets(t *testing.T) {
	arp:=&fakeARP{}
	options:=DefaultOptions()
	options.Workers=2
	options.QueueSize=1
	options.RatePerSecond=1000
	options.Burst=20
	options.EnableICMP=false
	options.EnableNeighborCache=false
	options.EnableReverseDNS=false
	options.TCPPorts=nil
	scanner,err:=NewScanner(options,Dependencies{
		ARP:arp,Prober:fakeProber{},Neighbors:emptyNeighbors{},
		Interfaces:fakeInterfaces{items:[]InterfaceInfo{{Name:"lab0",Up:true,Index:1,Addresses:[]InterfaceAddress{{Address:"192.0.2.1",Prefix:"192.0.2.0/30"}}}}},
		Resolver:fakeResolver{},Clock:func()time.Time{return time.Date(2030,1,1,0,0,0,0,time.UTC)},
	})
	if err!=nil{t.Fatal(err)}
	report,err:=scanner.Discover(context.Background(),validApproval(),[]string{"192.0.2.0/29"},nil)
	if err!=nil{t.Fatal(err)}
	arp.mu.Lock()
	calls:=append([]string(nil),arp.calls...)
	arp.mu.Unlock()
	if len(calls)!=1||calls[0]!="192.0.2.2@lab0"{t.Fatalf("ARP calls=%v; want only the remote usable address on lab0",calls)}
	for _,call:=range calls{if !strings.HasSuffix(call,"@lab0"){t.Fatalf("unexpected ARP interface: %s",call)}}
	statuses:=map[string]string{}
	for _,item:=range report.Targets{statuses[item.Address]=item.Status}
	if statuses["192.0.2.2"]!="responsive"{t.Fatalf("ARP reply not recognized: %s",statuses["192.0.2.2"])}
	if statuses["192.0.2.1"]!="no_response_observed"{t.Fatalf("local interface address was probed: %s",statuses["192.0.2.1"])}
	if statuses["192.0.2.3"]!="no_response_observed"{t.Fatalf("local broadcast address was probed: %s",statuses["192.0.2.3"])}
	if statuses["192.0.2.4"]!="no_response_observed"{t.Fatalf("off-link host unexpectedly probed: %s",statuses["192.0.2.4"])}
}

type fakeServiceIdentifier struct { calls []uint16; values map[uint16]ServiceObservation }
func(f *fakeServiceIdentifier)Identify(_ context.Context,_ string,port uint16,_ time.Duration)ServiceObservation {
 f.calls=append(f.calls,port)
 return f.values[port]
}
func TestServiceIdentificationOnlyRunsAfterConfirmedTCPConnection(t *testing.T) {
 prober:=fakeProber{tcp:map[string]ProbeResult{
  "192.0.2.1:80":{Status:ProbeResponded},
  "192.0.2.1:22":{Status:ProbeRefused},
 }}
 services:=&fakeServiceIdentifier{values:map[uint16]ServiceObservation{
  80:{Port:80,Transport:"tcp",Service:"http",Fingerprint:"HTTP 200",Confidence:"high",Confirmed:true},
 }}
 options:=DefaultOptions()
 options.Workers=1;options.QueueSize=1;options.RatePerSecond=1000;options.Burst=10
 options.EnableARP=false;options.EnableICMP=false;options.EnableNeighborCache=false;options.EnableReverseDNS=false
 options.TCPPorts=[]uint16{80,22};options.EnableServiceIdentification=true
 scanner,err:=NewScanner(options,Dependencies{Prober:prober,Services:services,ServicePolicy:&ServicePolicy{allowed:map[string]map[uint16]struct{}{"192.0.2.1":{80:{}}}},Neighbors:emptyNeighbors{},Interfaces:fakeInterfaces{},Resolver:fakeResolver{},Clock:func()time.Time{return time.Date(2030,1,1,0,0,0,0,time.UTC)}})
 if err!=nil{t.Fatal(err)}
 report,err:=scanner.Discover(context.Background(),validApproval(),[]string{"192.0.2.1"},nil)
 if err!=nil{t.Fatal(err)}
 if len(services.calls)!=1||services.calls[0]!=80{t.Fatalf("service identification calls=%v; refused port must not be identified",services.calls)}
 if len(report.Targets)!=1||len(report.Targets[0].Services)!=1{t.Fatalf("service observations missing: %+v",report.Targets)}
 if report.Targets[0].Services[0].Service!="http"||!report.Targets[0].Services[0].Confirmed{t.Fatalf("unexpected service: %+v",report.Targets[0].Services[0])}
 if report.Targets[0].Services[0].ExposureStatus!="expected"{t.Fatalf("policy classification=%s",report.Targets[0].Services[0].ExposureStatus)}
 found:=false
 for _,item:=range report.Targets[0].Evidence{if item.Method=="service_fingerprint"{found=true}}
 if !found{t.Fatal("confirmed service fingerprint lacks evidence provenance")}
}

func TestReportTopologyOrderingIsDeterministic(t *testing.T){
	report:=Report{SnapshotID:"snapshot",EngineVersion:"test",RequestedScopes:[]string{"192.0.2.0/29"},Targets:[]HostResult{
		{Address:"192.0.2.2",Status:"responsive",Methods:[]string{"tcp_connect_response"},Evidence:[]contracts.EvidenceRecord{{Source:"test",Method:"tcp_connect_response"}}},
		{Address:"192.0.2.1",Status:"responsive",Methods:[]string{"icmp_echo"},Evidence:[]contracts.EvidenceRecord{{Source:"test",Method:"icmp_echo"}}},
	}}
	topology:=buildTopology(report)
	if len(topology.Nodes)!=2{t.Fatal("expected 2 nodes")}
	if !sort.SliceIsSorted(topology.Nodes,func(i,j int)bool{return topology.Nodes[i].ID<topology.Nodes[j].ID}){t.Fatal("nodes are not sorted")}
}

func TestScannerRejectsNonFiniteProbeRate(t *testing.T) {
	options := DefaultOptions()
	options.RatePerSecond = math.NaN()
	if _, err := NewScanner(options, Dependencies{}); err == nil {
		t.Fatal("NaN probe rate must be rejected")
	}
}

 
type allResponsiveProber struct{}
func(allResponsiveProber)ICMPEcho(context.Context,string,time.Duration)ProbeResult{return ProbeResult{Status:ProbeResponded}}
func(allResponsiveProber)TCPConnect(context.Context,string,uint16,time.Duration)ProbeResult{return ProbeResult{Status:ProbeNoResponse}}

type concurrencyResolver struct{active atomic.Int32;maximum atomic.Int32;calls atomic.Int32}
func(r *concurrencyResolver)LookupAddr(ctx context.Context,_ string)([]string,error){
 current:=r.active.Add(1)
 for{previous:=r.maximum.Load();if current<=previous||r.maximum.CompareAndSwap(previous,current){break}}
 r.calls.Add(1)
 defer r.active.Add(-1)
 timer:=time.NewTimer(20*time.Millisecond);defer timer.Stop()
 select{case<-ctx.Done():return nil,ctx.Err();case<-timer.C:return []string{"zeta.example.","alpha.example."},nil}
}
func TestReverseDNSUsesBoundedConcurrentWorkersAndStableNameSelection(t *testing.T){
 options:=DefaultOptions()
 options.Workers=3;options.QueueSize=2;options.Timeout=200*time.Millisecond
 options.RatePerSecond=1000;options.Burst=100
 options.EnableARP=false;options.EnableICMP=true;options.EnableNeighborCache=false
 options.EnableReverseDNS=true;options.EnableServiceIdentification=false;options.TCPPorts=nil
 resolver:=&concurrencyResolver{}
 scanner,err:=NewScanner(options,Dependencies{
  Prober:allResponsiveProber{},Resolver:resolver,Interfaces:fakeInterfaces{},
  Clock:func()time.Time{return time.Date(2030,1,1,0,0,0,0,time.UTC)},
 })
 if err!=nil{t.Fatal(err)}
 report,err:=scanner.Discover(context.Background(),validApproval(),[]string{"192.0.2.0/29"},nil)
 if err!=nil{t.Fatal(err)}
 if resolver.calls.Load()!=6{t.Fatalf("reverse DNS calls=%d, want 6",resolver.calls.Load())}
 if resolver.maximum.Load()<2{t.Fatalf("reverse DNS lookups did not overlap; max concurrency=%d",resolver.maximum.Load())}
 if resolver.maximum.Load()>int32(options.Workers){t.Fatalf("reverse DNS concurrency=%d exceeds worker bound %d",resolver.maximum.Load(),options.Workers)}
 for _,host:=range report.Targets{if host.Hostname!="alpha.example"{t.Fatalf("unstable PTR selection for %s: %q",host.Address,host.Hostname)}}
}

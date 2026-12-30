package discovery

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/itswanheda/spectrascan/engine/go/internal/contracts"
)

func benchmarkEventReport(hostCount int) Report {
	observedAt:=time.Date(2030,1,1,0,0,0,0,time.UTC).Format(time.RFC3339Nano)
	targets:=make([]HostResult,hostCount)
	for i:=range targets {
		address:=fmt.Sprintf("10.0.%d.%d",i/250,(i%250)+1)
		targets[i]=HostResult{
			Address:address,
			Evidence:[]contracts.EvidenceRecord{
				{Source:"benchmark",Method:"icmp_echo",ObservedAt:observedAt,Details:map[string]any{"outcome":"reply"}},
				{Source:"benchmark",Method:"tcp_connect_response",ObservedAt:observedAt,Details:map[string]any{"port":443}},
				{Source:"benchmark",Method:"service_fingerprint",ObservedAt:observedAt,Details:map[string]any{"service":"https"}},
			},
			DeviceProfile:DeviceProfile{Classification:"inferred",DeviceType:"server",Confidence:.88,
				Evidence:[]contracts.EvidenceRecord{{Source:"benchmark",Method:"profile",ObservedAt:observedAt,Details:map[string]any{"authoritative_identity":false}}}},
		}
	}
	return Report{SnapshotID:"benchmark-snapshot",Targets:targets}
}

func BenchmarkBuildDeviceProfile(b *testing.B) {
	host:=HostResult{Hostname:"server.example",Services:[]ServiceObservation{
		{Port:22,Service:"ssh",Fingerprint:"OpenSSH_9.6p1 Ubuntu",Confirmed:true},
		{Port:80,Service:"http",Fingerprint:"nginx/1.24.0 Linux",Confirmed:true},
		{Port:443,Service:"https",Fingerprint:"Apache/2.4 Linux",Confirmed:true},
		{Port:3306,Service:"mysql",Fingerprint:"MySQL database server",Confirmed:true},
		{Port:53,Service:"dns",Fingerprint:"BIND server",Confirmed:true},
	}}
	b.ReportAllocs()
	b.ResetTimer()
	for i:=0;i<b.N;i++ { _=BuildDeviceProfile(host) }
}

func BenchmarkBuildEvents(b *testing.B) {
	for _,size:=range []int{100,1000,5000} {
		b.Run(fmt.Sprintf("%d_hosts",size),func(b *testing.B){
			report:=benchmarkEventReport(size)
			b.ReportAllocs()
			b.ReportMetric(float64(size),"hosts/op")
			b.ResetTimer()
			for i:=0;i<b.N;i++ { _,_=buildEvents(report,MaxReportEvents) }
		})
	}
}

func BenchmarkEncodeEventsJSONL(b *testing.B) {
	events,_:=buildEvents(benchmarkEventReport(2000),MaxReportEvents)
	b.ReportAllocs()
	b.ResetTimer()
	for i:=0;i<b.N;i++ {
		if _,err:=EncodeEventsJSONL(events);err!=nil { b.Fatal(err) }
	}
}

func BenchmarkExpandAuthorizedScope(b *testing.B) {
	now:=time.Date(2030,1,1,0,0,0,0,time.UTC)
	approval:=AuthorizationFile{
		Authorized:true,AuthorizedBy:"Benchmark",Ticket:"PERF-1",
		Purpose:"Synthetic benchmark data",ExpiresAt:time.Date(2035,1,1,0,0,0,0,time.UTC),
		Networks:[]string{"10.0.0.0/16"},
	}
	for _,item:=range []struct{name,scope string;size int}{
		{"small","10.0.0.0/26",62},
		{"medium","10.0.0.0/23",510},
		{"near_limit","10.0.0.0/20",4094},
	} {
		b.Run(item.name,func(b *testing.B){
			b.ReportAllocs()
			b.ReportMetric(float64(item.size),"targets/op")
			b.ResetTimer()
			for i:=0;i<b.N;i++ {
				if _,_,err:=ExpandAuthorizedScope(approval,[]string{item.scope},4096,now);err!=nil { b.Fatal(err) }
			}
		})
	}
}

type benchmarkProber struct{}
func(benchmarkProber)ICMPEcho(context.Context,string,time.Duration)ProbeResult { return ProbeResult{Status:ProbeNoResponse} }
func(benchmarkProber)TCPConnect(context.Context,string,uint16,time.Duration)ProbeResult { return ProbeResult{Status:ProbeNoResponse} }

func BenchmarkScannerDiscover(b *testing.B) {
	now:=time.Date(2030,1,1,0,0,0,0,time.UTC)
	approval:=AuthorizationFile{
		Authorized:true,AuthorizedBy:"Benchmark",Ticket:"PERF-2",
		Purpose:"Synthetic scanner benchmark",ExpiresAt:time.Date(2035,1,1,0,0,0,0,time.UTC),
		Networks:[]string{"10.0.0.0/16"},
	}
	for _,item:=range []struct{name,scope string;hosts int}{
		{"small","10.0.0.0/26",62},
		{"medium","10.0.0.0/23",510},
	} {
		b.Run(item.name,func(b *testing.B){
			options:=DefaultOptions()
			options.Workers=32
			options.QueueSize=128
			options.Timeout=50*time.Millisecond
			options.RatePerSecond=1000
			options.Burst=100
			options.EnableARP=false
			options.EnableICMP=false
			options.EnableNeighborCache=false
			options.EnableReverseDNS=false
			options.EnableServiceIdentification=false
			options.TCPPorts=[]uint16{443}
			scanner,err:=NewScanner(options,Dependencies{
				Prober:benchmarkProber{},Interfaces:fakeInterfaces{},Neighbors:emptyNeighbors{},Resolver:fakeResolver{},
				Clock:func()time.Time{return now},
			})
			if err!=nil { b.Fatal(err) }
			b.ReportAllocs()
			b.ReportMetric(float64(item.hosts),"hosts/op")
			b.ResetTimer()
			for i:=0;i<b.N;i++ {
				if _,err:=scanner.Discover(context.Background(),approval,[]string{item.scope},nil);err!=nil { b.Fatal(err) }
			}
		})
	}
}

package segmentation

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)

func benchmarkDiscoveryReport(hostCount int) discovery.Report {
	targets:=make([]discovery.HostResult,hostCount)
	for i:=range targets {
		address:=netip.AddrFrom4([4]byte{10,byte(i>>16),byte(i>>8),byte(i)}).String()
		targets[i]=discovery.HostResult{
			Address:address,Status:"responsive",
			TCPResponses:[]discovery.TCPResponse{
				{Port:22,State:"connected"},{Port:80,State:"refused"},{Port:443,State:"connected"},
			},
			Services:[]discovery.ServiceObservation{
				{Port:22,Transport:"tcp",Confirmed:true},{Port:443,Transport:"tcp",Confirmed:true},
			},
		}
	}
	return discovery.Report{
		Schema:"spectrascan-discovery/1.0",SnapshotID:"benchmark-snapshot",Status:"completed",
		RequestedScopes:[]string{"10.0.0.0/8"},Targets:targets,
	}
}

func BenchmarkAnalyze(b *testing.B) {
	for _,size:=range []int{100,1000,10000} {
		b.Run(fmt.Sprintf("%d_hosts",size),func(b *testing.B){
			input:=benchmarkDiscoveryReport(size)
			b.ReportAllocs()
			b.ReportMetric(float64(size),"hosts/op")
			b.ResetTimer()
			for i:=0;i<b.N;i++ {
				if _,err:=Analyze(input);err!=nil { b.Fatal(err) }
			}
		})
	}
}

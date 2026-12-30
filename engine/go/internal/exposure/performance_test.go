package exposure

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
				{Port:22,Transport:"tcp",Service:"ssh",Fingerprint:"OpenSSH 9.6p1",Confirmed:true},
				{Port:443,Transport:"tcp",Service:"https",Fingerprint:"nginx 1.24.0",Confirmed:true},
			},
			DeviceProfile:discovery.DeviceProfile{DeviceType:"server",OSFamily:"linux_unix",Classification:"inferred"},
		}
	}
	return discovery.Report{Schema:"spectrascan-discovery/1.0",SnapshotID:"benchmark-snapshot",Status:"completed",Targets:targets}
}

func benchmarkFeed() Feed {
	rows:=make([]Vulnerability,8)
	for i:=range rows {
		product,version:="OpenSSH","9.6p1"
		if i>=4 { product,version="nginx","1.24.0" }
		rows[i]=Vulnerability{
			CVE:fmt.Sprintf("CVE-2025-%04d",1000+i),Product:product,Version:version,
			Severity:"high",Source:"synthetic-benchmark-feed",
		}
	}
	return Feed{Version:"1.0",Vulnerabilities:rows}
}

func BenchmarkAnalyze(b *testing.B) {
	feed:=benchmarkFeed()
	for _,size:=range []int{100,1000,5000} {
		b.Run(fmt.Sprintf("%d_hosts",size),func(b *testing.B){
			input:=benchmarkDiscoveryReport(size)
			b.ReportAllocs()
			b.ReportMetric(float64(size),"hosts/op")
			b.ResetTimer()
			for i:=0;i<b.N;i++ {
				if _,err:=Analyze(input,feed);err!=nil { b.Fatal(err) }
			}
		})
	}
}

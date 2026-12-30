package discovery

import (
 "testing"
 "github.com/itswanheda/spectrascan/engine/go/internal/contracts"
)
func TestBuildDeviceProfileRequiresEvidenceAndRemainsInferred(t *testing.T){
 p:=BuildDeviceProfile(HostResult{Address:"192.0.2.10",Hostname:"edge-router-01"})
 if p.DeviceType!="router"||p.Classification!="inferred"||p.Confidence<.8{t.Fatalf("profile=%#v",p)}
 if len(p.Evidence)!=1{t.Fatalf("missing evidence: %#v",p)}
 if err:=contracts.ValidateObservation(contracts.Inferred,&p.Confidence,p.Evidence);err!=nil{t.Fatal(err)}
}
func TestBuildDeviceProfileUsesConfirmedServicesOnly(t *testing.T){
 p:=BuildDeviceProfile(HostResult{Services:[]ServiceObservation{{Service:"nginx",Fingerprint:"nginx/1.25",Confirmed:false}}})
 if p.DeviceType!="unknown"||len(p.Evidence)!=0{t.Fatalf("unconfirmed service influenced profile: %#v",p)}
}
func TestBuildDeviceProfileCorrelatesServerAndOSHints(t *testing.T){
 h:=HostResult{Services:[]ServiceObservation{{Service:"ssh",Fingerprint:"SSH-2.0-OpenSSH_9.0 Ubuntu",Confirmed:true},{Service:"http",Fingerprint:"HTTP/1.1 200 OK Server: nginx/1.25",Confirmed:true},{Port:21,Service:"ftp",Fingerprint:"220 Debian FTP server",Confirmed:true}}}
 p:=BuildDeviceProfile(h)
 if p.DeviceType!="server"||p.OSFamily!="linux_unix"||p.Classification!="inferred"{t.Fatalf("profile=%#v",p)}
}
func TestBuildDeviceProfileDoesNotInventUnknownDevice(t *testing.T){
 p:=BuildDeviceProfile(HostResult{Address:"192.0.2.11"})
 if p.DeviceType!="unknown"||p.OSFamily!="unknown"||p.Confidence!=0||len(p.Evidence)!=0{t.Fatalf("profile=%#v",p)}
}

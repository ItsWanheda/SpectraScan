package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)

func TestParsePortsRejectsDuplicateAndInvalidValues(t *testing.T){
	if _,err:=parsePorts("80,80");err==nil{t.Fatal("duplicate port accepted")}
	if _,err:=parsePorts("65536");err==nil{t.Fatal("invalid port accepted")}
	ports,err:=parsePorts("443, 8443");if err!=nil{t.Fatal(err)}
	if len(ports)!=2||ports[0]!=443||ports[1]!=8443{t.Fatalf("ports=%v",ports)}
}
func TestWriteReportDoesNotOverwriteByDefault(t *testing.T){
	path:=filepath.Join(t.TempDir(),"report.json")
	if err:=writeReport(path,[]byte("{}\n"),false);err!=nil{t.Fatal(err)}
	if err:=writeReport(path,[]byte("{\"new\":true}\n"),false);err==nil{t.Fatal("existing report overwritten")}
	if err:=writeReport(path,[]byte("{\"new\":true}\n"),true);err!=nil{t.Fatal(err)}
	data,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
	if !bytes.Contains(data,[]byte("\"new\"")){t.Fatalf("report not replaced: %s",data)}
}
func TestEncodeEventsJSONLIsWrittenAtomically(t *testing.T){
 path:=filepath.Join(t.TempDir(),"events.jsonl")
 data,err:=discovery.EncodeEventsJSONL([]discovery.NetworkEvent{{EventID:"event-1",EventType:"host_reachability_observed",Target:"192.0.2.1"}})
 if err!=nil{t.Fatal(err)}
 if err:=writeReport(path,data,false);err!=nil{t.Fatal(err)}
 if err:=writeReport(path,data,false);err==nil{t.Fatal("event file overwritten without explicit permission")}
}
func TestDiscoverRequiresAuthorizationAndScope(t *testing.T){
	var stdout,stderr bytes.Buffer
	if code:=runDiscover(nil,[]string{"--authorization","approval.json"},&stdout,&stderr);code!=2{t.Fatalf("exit=%d",code)}
}

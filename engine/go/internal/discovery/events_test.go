package discovery

import (
 "encoding/json"
 "testing"
 "time"
 "github.com/itswanheda/spectrascan/engine/go/internal/contracts"
)
func TestBuildEventsUsesOnlyTimestampedEvidenceAndStableOrdering(t *testing.T){
 at:=time.Date(2030,1,1,0,0,0,0,time.UTC);later:=at.Add(time.Second)
 report:=Report{SnapshotID:"snapshot-1",Targets:[]HostResult{
  {Address:"192.0.2.2",Evidence:[]contracts.EvidenceRecord{{Source:"test",Method:"tcp_connect_response",ObservedAt:later.Format(time.RFC3339Nano),Details:map[string]any{"port":443}}}},
  {Address:"192.0.2.1",Evidence:[]contracts.EvidenceRecord{{Source:"test",Method:"icmp_echo",ObservedAt:at.Format(time.RFC3339Nano),Details:map[string]any{"outcome":"reply"}},{Source:"test",Method:"missing_time",Details:map[string]any{}}}},
 }}
 events,truncated:=buildEvents(report,10)
 if truncated||len(events)!=2{t.Fatalf("events=%d truncated=%v",len(events),truncated)}
 if events[0].Target!="192.0.2.1"||events[0].EventType!="host_reachability_observed"{t.Fatalf("first=%#v",events[0])}
 if events[1].EventType!="tcp_response_observed"||events[1].Sequence!=2{t.Fatalf("second=%#v",events[1])}
 again,_:=buildEvents(report,10);if events[0].EventID!=again[0].EventID{t.Fatal("event IDs are not deterministic")}
}
func TestBuildEventsKeepsInferenceDistinctFromObservation(t *testing.T){
 at:=time.Date(2030,1,1,0,0,0,0,time.UTC);confidence:=.82
 report:=Report{SnapshotID:"s",Targets:[]HostResult{{Address:"192.0.2.9",DeviceProfile:DeviceProfile{Classification:"inferred",DeviceType:"router",Confidence:confidence,Evidence:[]contracts.EvidenceRecord{{Source:"profile",Method:"fingerprint",ObservedAt:at.Format(time.RFC3339Nano),Details:map[string]any{"authoritative_identity":false}}}}}}}
 events,_:=buildEvents(report,10)
 if len(events)!=1||events[0].Classification!=contracts.Inferred||events[0].EventType!="device_profile_inferred"{t.Fatalf("events=%#v",events)}
 if events[0].Confidence==nil||*events[0].Confidence!=confidence{t.Fatalf("confidence=%v",events[0].Confidence)}
}
func TestBuildEventsReportsTruncation(t *testing.T){
 at:=time.Date(2030,1,1,0,0,0,0,time.UTC).Format(time.RFC3339Nano)
 report:=Report{SnapshotID:"s",Targets:[]HostResult{{Address:"192.0.2.1",Evidence:[]contracts.EvidenceRecord{{Source:"a",Method:"icmp_echo",ObservedAt:at,Details:map[string]any{}},{Source:"b",Method:"neighbor_cache",ObservedAt:at,Details:map[string]any{}}}}}}
 events,truncated:=buildEvents(report,1);if !truncated||len(events)!=1{t.Fatalf("events=%d truncated=%v",len(events),truncated)}
}
func TestEncodeEventsJSONLProducesValidLines(t *testing.T){
 data,err:=encodeEventsJSONL([]NetworkEvent{{EventID:"id-1",EventType:"host_reachability_observed",Target:"192.0.2.1",Details:map[string]any{"port":80}}})
 if err!=nil{t.Fatal(err)}
 var decoded NetworkEvent;if err:=json.Unmarshal(data,&decoded);err!=nil{t.Fatal(err)}
 if decoded.EventID!="id-1"||decoded.Target!="192.0.2.1"{t.Fatalf("decoded=%#v",decoded)}
}

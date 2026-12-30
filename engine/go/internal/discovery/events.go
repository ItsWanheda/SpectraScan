package discovery

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "sort"
 "time"
 "github.com/itswanheda/spectrascan/engine/go/internal/contracts"
)

const MaxReportEvents = 50000

// NetworkEvent describes collector evidence, not packet capture or traffic volume.
type NetworkEvent struct {
 EventID string `json:"event_id"`
 Sequence uint64 `json:"sequence"`
 SnapshotID string `json:"snapshot_id"`
 EventType string `json:"event_type"`
 ObservedAt time.Time `json:"observed_at"`
 Target string `json:"target"`
 Classification contracts.Classification `json:"classification"`
 Source string `json:"source"`
 Method string `json:"method"`
 Confidence *float64 `json:"confidence,omitempty"`
 Details map[string]any `json:"details"`
 Evidence []contracts.EvidenceRecord `json:"evidence"`
}

func buildEvents(report Report, limit int) ([]NetworkEvent,bool) {
 if limit<1 { return []NetworkEvent{},len(report.Targets)>0 }
 events:=make([]NetworkEvent,0)
 for _,host:=range report.Targets {
  for _,e:=range host.Evidence {
   at,err:=time.Parse(time.RFC3339Nano,e.ObservedAt);if err!=nil{continue}
   events=append(events,newNetworkEvent(report.SnapshotID,host.Address,eventTypeForMethod(e.Method),at,contracts.Observed,e.Source,e.Method,nil,e.Details,[]contracts.EvidenceRecord{e}))
  }
  p:=host.DeviceProfile
  if p.Classification=="inferred"&&(p.DeviceType!="unknown"||p.OSFamily!="unknown") {
   for _,e:=range p.Evidence {
    at,err:=time.Parse(time.RFC3339Nano,e.ObservedAt);if err!=nil{continue}
    confidence:=p.Confidence;if p.DeviceType=="unknown"{confidence=p.OSConfidence}
    details:=map[string]any{"device_type":p.DeviceType,"os_family":p.OSFamily,"signals":p.Signals}
    events=append(events,newNetworkEvent(report.SnapshotID,host.Address,"device_profile_inferred",at,contracts.Inferred,e.Source,e.Method,&confidence,details,[]contracts.EvidenceRecord{e}))
   }
  }
 }
 sort.Slice(events,func(i,j int)bool{
  if !events[i].ObservedAt.Equal(events[j].ObservedAt){return events[i].ObservedAt.Before(events[j].ObservedAt)}
  if events[i].Target!=events[j].Target{return events[i].Target<events[j].Target}
  if events[i].EventType!=events[j].EventType{return events[i].EventType<events[j].EventType}
  return events[i].EventID<events[j].EventID
 })
 truncated:=len(events)>limit;if truncated{events=events[:limit]}
 for i:=range events{events[i].Sequence=uint64(i+1)}
 return events,truncated
}
func newNetworkEvent(snapshot,target,eventType string,at time.Time,class contracts.Classification,source,method string,confidence *float64,details map[string]any,evidence []contracts.EvidenceRecord)NetworkEvent {
 canonical,_:=json.Marshal(struct{Snapshot,Target,Type,Observed,Source,Method string;Details map[string]any}{snapshot,target,eventType,at.UTC().Format(time.RFC3339Nano),source,method,details})
 sum:=sha256.Sum256(canonical)
 return NetworkEvent{EventID:hex.EncodeToString(sum[:]),SnapshotID:snapshot,EventType:eventType,ObservedAt:at.UTC(),Target:target,Classification:class,Source:source,Method:method,Confidence:confidence,Details:details,Evidence:evidence}
}
func eventTypeForMethod(method string)string {
 switch method {
 case "arp_reply","icmp_echo":return "host_reachability_observed"
 case "neighbor_cache":return "neighbor_cache_observed"
 case "reverse_dns_ptr":return "hostname_observed"
 case "tcp_connect_response":return "tcp_response_observed"
 case "service_fingerprint":return "service_identified"
 case "tls_handshake":return "tls_configuration_observed"
 default:return "evidence_observed"
 }
}
func encodeEventsJSONL(events []NetworkEvent)([]byte,error) {
 out:=make([]byte,0,len(events)*256)
 for _,event:=range events{line,err:=json.Marshal(event);if err!=nil{return nil,fmt.Errorf("marshal event %s: %w",event.EventID,err)};out=append(out,line...);out=append(out,'\n')}
 return out,nil
}

// EncodeEventsJSONL exposes the stable event interchange encoding to the CLI
// and future Python bridge adapters.
func EncodeEventsJSONL(events []NetworkEvent) ([]byte,error) { return encodeEventsJSONL(events) }

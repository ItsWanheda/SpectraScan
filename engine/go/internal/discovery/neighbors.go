package discovery

import (
 "context"
 "fmt"
 "net"
 "net/netip"
 "os/exec"
 "runtime"
 "strings"
 "time"
)

type NeighborSource interface { Lookup(context.Context, []string) (map[string]string, error) }
type SystemNeighborSource struct{}

func (SystemNeighborSource) Lookup(ctx context.Context, targets []string) (map[string]string, error) {
 commands:=[][]string{{"arp","-a"}}
 if runtime.GOOS=="linux" { commands=[][]string{{"ip","neigh","show"},{"arp","-a"}} }
 var lastErr error
 for _,entry:=range commands {
  path,err:=exec.LookPath(entry[0])
  if err!=nil { lastErr=err;continue }
  probeCtx,cancel:=context.WithTimeout(ctx,3*time.Second)
  cmd:=exec.CommandContext(probeCtx,path,entry[1:]...)
  output:=&boundedBuffer{limit:2<<20};cmd.Stdout,cmd.Stderr=output,output
  runErr:=cmd.Run();cancel()
  if runErr==nil { return ParseNeighborTable(output.data,targets),nil }
  lastErr=runErr
 }
 if lastErr==nil { lastErr=fmt.Errorf("no supported neighbor table utility is available") }
 return map[string]string{},fmt.Errorf("read neighbor table: %w",lastErr)
}

// ParseNeighborTable supports common ip-neigh, arp -a, and Windows arp output.
// A cached entry does not prove that the endpoint is currently reachable.
func ParseNeighborTable(output []byte,targets []string)map[string]string {
 allowed:=make(map[string]struct{},len(targets));for _,target:=range targets{allowed[target]=struct{}{}}
 result:=make(map[string]string)
 for _,line:=range strings.Split(string(output),"\n"){
  var address,mac string
  for _,field:=range strings.Fields(line){
   candidate:=strings.Trim(field,"()[],:")
   if parsed,err:=netip.ParseAddr(candidate);err==nil&&parsed.Zone()==""{address=parsed.String()}
   if parsed,err:=net.ParseMAC(candidate);err==nil&&len(parsed)==6{mac=NormalizeMAC(parsed.String())}
  }
  if address!=""&&mac!=""{if _,ok:=allowed[address];ok{result[address]=mac}}
 }
 return result
}
func NormalizeMAC(value string)string{
 parsed,err:=net.ParseMAC(strings.TrimSpace(value));if err!=nil||len(parsed)!=6{return ""}
 parts:=make([]string,6);for i,part:=range parsed{parts[i]=fmt.Sprintf("%02X",part)}
 return strings.Join(parts,":")
}

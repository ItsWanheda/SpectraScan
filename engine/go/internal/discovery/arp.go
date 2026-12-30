package discovery

import (
 "context"
 "fmt"
 "net/netip"
 "strings"
 "os/exec"
 "runtime"
 "strconv"
 "time"
)

// ARPProber performs one who-has request on a directly connected IPv4 link.
type ARPProber interface { Probe(context.Context,string,string,time.Duration) ProbeResult }
type SystemARPProber struct{}

func (SystemARPProber) Probe(ctx context.Context,address,interfaceName string,timeout time.Duration)ProbeResult{
 result:=ProbeResult{Status:ProbeNoResponse,Method:"arp_request"}
 if ctx==nil||validateProbeTimeout(timeout)!=nil||validateARPInterfaceName(interfaceName)!=nil{result.Status,result.Detail=ProbeUnavailable,"invalid ARP probe context, timeout, or interface";return result}
 target,err:=netip.ParseAddr(address)
 if err!=nil||!target.Is4()||target.IsUnspecified()||target.IsMulticast(){result.Status,result.Detail=ProbeUnavailable,"ARP requires a valid unicast IPv4 address";return result}
 if interfaceName==""{result.Status,result.Detail=ProbeUnavailable,"target is not on a directly connected local interface";return result}
 if runtime.GOOS!="linux"&&runtime.GOOS!="darwin"{result.Status,result.Detail=ProbeUnavailable,"active ARP command probing is unsupported on this platform";return result}
 path,err:=exec.LookPath("arping");if err!=nil{result.Status,result.Detail=ProbeUnavailable,"arping utility is unavailable";return result}
 probeCtx,cancel:=context.WithTimeout(ctx,timeout+250*time.Millisecond);defer cancel()
 waitSeconds:=timeout.Seconds();if waitSeconds<1{waitSeconds=1}
 args:=[]string{"-c","1","-w",strconv.FormatFloat(waitSeconds,'f',1,64),"-I",interfaceName,target.String()}
 cmd:=exec.CommandContext(probeCtx,path,args...)
 output:=&boundedBuffer{limit:2048};cmd.Stdout,cmd.Stderr=output,output
 if err:=cmd.Run();err==nil{result.Status,result.Detail=ProbeResponded,"ARP reply received"
 }else if probeCtx.Err()!=nil{result.Detail="ARP probe timed out or was cancelled"
 }else{result.Detail="no ARP reply was confirmed; interface permissions and link state may affect the result"}
 return result
}

func localInterfaceForTarget(address string,interfaces []InterfaceInfo)string{
 target,err:=netip.ParseAddr(address)
 if err!=nil||!target.Is4(){return ""}
 bestName:=""
	bestPrefixBits:=-1
 for _,item:=range interfaces {
  if !item.Up { continue }
  for _,candidate:=range item.Addresses {
   prefix,parseErr:=netip.ParsePrefix(candidate.Prefix)
   if parseErr!=nil||!prefix.Addr().Is4()||!prefix.Contains(target){continue}
   localAddress,addressErr:=netip.ParseAddr(candidate.Address)
   if addressErr==nil&&localAddress==target { continue }
   if prefix.Bits()<=30 {
    network:=prefix.Masked().Addr()
    if target==network||target==ipv4Broadcast(prefix) { continue }
   }
   if prefix.Bits()>bestPrefixBits { bestPrefixBits=prefix.Bits();bestName=item.Name }
  }
 }
 return bestName
}

func ipv4Broadcast(prefix netip.Prefix)netip.Addr {
 address:=prefix.Masked().Addr().As4()
 for bit:=prefix.Bits();bit<32;bit++ {
  byteIndex:=bit/8
  bitOffset:=uint(7-bit%8)
  address[byteIndex]|=byte(1<<bitOffset)
 }
 return netip.AddrFrom4(address)
}
func validateARPInterfaceName(name string)error{
 if name==""||len(name)>128||strings.HasPrefix(name,"-")||strings.ContainsAny(name,"/\\\\ \t\r\n"){return fmt.Errorf("invalid ARP interface name")}
 for _,r:=range name{if r<32||r==127{return fmt.Errorf("invalid ARP interface name")}}
 return nil
}

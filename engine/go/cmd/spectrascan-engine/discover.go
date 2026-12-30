package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/itswanheda/spectrascan/engine/go/internal/config"
	"github.com/itswanheda/spectrascan/engine/go/internal/discovery"
)

type stringList []string
func (s *stringList) String() string { return strings.Join(*s,",") }
func (s *stringList) Set(value string) error {
	if strings.TrimSpace(value)=="" { return fmt.Errorf("scope cannot be empty") }
	*s=append(*s,strings.TrimSpace(value))
	return nil
}

func runDiscover(ctx context.Context,args []string,stdout,stderr io.Writer) int {
	flags:=flag.NewFlagSet("discover",flag.ContinueOnError)
	flags.SetOutput(stderr)
	authorizationPath:=flags.String("authorization","","path to an explicit authorization JSON record")
	var scopes stringList
	flags.Var(&scopes,"scope","approved IP address or CIDR; may be repeated")
	outputPath:=flags.String("output","-","JSON output path, or - for stdout")
	overwrite:=flags.Bool("overwrite",false,"atomically replace an existing report file")
	timeout:=flags.Duration("timeout",750*time.Millisecond,"per-probe timeout (50ms–10s)")
	workers:=flags.Int("workers",0,"bounded worker count (defaults to engine configuration)")
	maxTargets:=flags.Int("max-targets",4096,"maximum expanded IP targets (1–4096)")
	rate:=flags.Float64("rate",20,"maximum probe starts per second (0.1–1000)")
	burst:=flags.Int("burst",5,"maximum immediate probe burst (1–100)")
	tcpPorts:=flags.String("tcp-ports","443,80","comma-separated TCP reachability ports; no service identification")
	noTCP:=flags.Bool("no-tcp",false,"disable TCP reachability probes")
	noICMP:=flags.Bool("no-icmp",false,"disable ICMP echo probes")
	noARP:=flags.Bool("no-arp",false,"disable active ARP probes on directly connected IPv4 interfaces")
	noNeighbors:=flags.Bool("no-neighbor-cache",false,"disable operating-system neighbor-cache lookup")
	noDNS:=flags.Bool("no-reverse-dns",false,"disable reverse DNS lookups")
 noService:=flags.Bool("no-service-identification",false,"disable bounded service fingerprint and TLS inspection after confirmed TCP connections")
 servicePolicyPath:=flags.String("service-policy","","optional exact-host/port JSON allowlist for unexpected exposure classification")
 eventsOutputPath:=flags.String("events-output","","optional JSONL path for evidence-backed discovery events")
	ouiPath:=flags.String("oui-db","","optional local IEEE OUI CSV database")
	if err:=flags.Parse(args);err!=nil { if errors.Is(err,flag.ErrHelp) { return 0 }; return 2 }
	if flags.NArg()!=0 { fmt.Fprintln(stderr,"unexpected positional arguments");return 2 }
	if *authorizationPath=="" || len(scopes)==0 {
		fmt.Fprintln(stderr,"discover requires --authorization and at least one --scope")
		return 2
	}
	cfg,err:=config.LoadFromEnv(os.LookupEnv)
	if err!=nil { fmt.Fprintf(stderr,"configuration invalid: %v\n",err);return 2 }
	workerCount:=*workers
	if workerCount==0 { workerCount=cfg.MaxConcurrentTasks }
	if workerCount>256 { fmt.Fprintln(stderr,"workers cannot exceed 256 in K2");return 2 }
	ports:=[]uint16{443,80}
	if *noTCP { ports=[]uint16{} } else {
		ports,err=parsePorts(*tcpPorts)
		if err!=nil { fmt.Fprintf(stderr,"invalid --tcp-ports: %v\n",err);return 2 }
	}
	options:=discovery.DefaultOptions()
	options.MaxTargets=*maxTargets
	options.Workers=workerCount
	options.QueueSize=cfg.MaxQueuedTasks
	if options.QueueSize>4096 { options.QueueSize=4096 }
	options.Timeout=*timeout
	options.RatePerSecond=*rate
	options.Burst=*burst
	options.TCPPorts=ports
	options.EnableICMP=!*noICMP
	options.EnableARP=!*noARP
	options.EnableNeighborCache=!*noNeighbors
	options.EnableReverseDNS=!*noDNS
 options.EnableServiceIdentification=!*noService
	servicePolicy,err:=discovery.LoadServicePolicy(*servicePolicyPath)
 if err!=nil { fmt.Fprintf(stderr,"service policy rejected: %v\\n",err);return 2 }
 scanner,err:=discovery.NewScanner(options,discovery.Dependencies{ServicePolicy:servicePolicy})
	if err!=nil { fmt.Fprintf(stderr,"invalid discovery options: %v\n",err);return 2 }
	approval,err:=discovery.LoadAuthorization(*authorizationPath,time.Now())
	if err!=nil { fmt.Fprintf(stderr,"authorization rejected: %v\n",err);return 2 }
	oui,err:=discovery.LoadOUIDatabase(*ouiPath)
	if err!=nil { fmt.Fprintf(stderr,"OUI database rejected: %v\n",err);return 2 }

	report,scanErr:=scanner.Discover(ctx,approval,scopes,oui)
	data,marshalErr:=json.MarshalIndent(report,"","  ")
	if marshalErr!=nil { fmt.Fprintf(stderr,"encode discovery report: %v\n",marshalErr);return 1 }
	data=append(data,'\n')
	if *eventsOutputPath!="" {
  if *eventsOutputPath==*outputPath { fmt.Fprintln(stderr,"events output must differ from report output");return 2 }
  eventData,eventErr:=discovery.EncodeEventsJSONL(report.Events)
  if eventErr!=nil { fmt.Fprintf(stderr,"encode event timeline: %v\n",eventErr);return 1 }
  if eventErr=writeReport(*eventsOutputPath,eventData,*overwrite);eventErr!=nil { fmt.Fprintf(stderr,"write event timeline: %v\n",eventErr);return 1 }
 }
 if *outputPath=="-" {
		if _,err:=stdout.Write(data);err!=nil { fmt.Fprintf(stderr,"write discovery report: %v\n",err);return 1 }
	} else if err:=writeReport(*outputPath,data,*overwrite);err!=nil {
		fmt.Fprintf(stderr,"write discovery report: %v\n",err);return 1
	}
	if scanErr!=nil {
		fmt.Fprintf(stderr,"discovery stopped with partial results: %v\n",scanErr)
		return 130
	}
	responsive,cacheOnly,services,tlsServices:=0,0,0,0
	for _,target:=range report.Targets {
		switch target.Status { case "responsive":responsive++;case "neighbor_cache_only":cacheOnly++ };for _,service:=range target.Services{if service.Confirmed{services++};if service.TLS!=nil{tlsServices++}}
	}
	fmt.Fprintf(stderr,"Discovery complete: targets=%d responsive=%d neighbor-cache-only=%d confirmed-services=%d tls-endpoints=%d events=%d topology-nodes=%d\n",len(report.Targets),responsive,cacheOnly,services,tlsServices,len(report.Events),len(report.Topology.Nodes))
	for _,warning:=range report.Warnings { fmt.Fprintf(stderr,"warning: %s\n",warning) }
	return 0
}

func parsePorts(raw string)([]uint16,error) {
	parts:=strings.Split(raw,",")
	if len(parts)==0 || len(parts)>8 { return nil,fmt.Errorf("provide 1–8 ports") }
	ports:=make([]uint16,0,len(parts))
	seen:=map[uint16]struct{}{}
	for _,part:=range parts {
		value,err:=strconv.Atoi(strings.TrimSpace(part))
		if err!=nil || value<1 || value>65535 { return nil,fmt.Errorf("invalid port %q",part) }
		port:=uint16(value)
		if _,ok:=seen[port];ok { return nil,fmt.Errorf("duplicate port %d",port) }
		seen[port]=struct{}{}
		ports=append(ports,port)
	}
	return ports,nil
}

func writeReport(path string,data []byte,overwrite bool) error {
	if strings.TrimSpace(path)=="" || path=="-" { return fmt.Errorf("a report file path is required") }
	if info,err:=os.Lstat(path);err==nil {
		if info.Mode()&os.ModeSymlink!=0 || !info.Mode().IsRegular() { return fmt.Errorf("report destination must be a regular non-symlink file") }
		if !overwrite { return fmt.Errorf("report already exists; pass --overwrite to replace it") }
	} else if !errors.Is(err,os.ErrNotExist) { return err }
	directory:=filepath.Dir(path)
	if err:=os.MkdirAll(directory,0700);err!=nil { return err }
	temp,err:=os.CreateTemp(directory,".spectrascan-discovery-*.tmp")
	if err!=nil { return err }
	tempName:=temp.Name()
	defer os.Remove(tempName)
	if err:=temp.Chmod(0600);err!=nil { _=temp.Close();return err }
	if _,err:=temp.Write(data);err!=nil { _=temp.Close();return err }
	if err:=temp.Sync();err!=nil { _=temp.Close();return err }
	if err:=temp.Close();err!=nil { return err }
	if overwrite {
		if info,err:=os.Lstat(path);err==nil && info.Mode()&os.ModeSymlink!=0 { return fmt.Errorf("refusing symlink report destination") }
		return os.Rename(tempName,path)
	}
	// A hard-link publishes the complete file atomically and fails rather than
	// overwriting a file created concurrently after the initial existence check.
	if err:=os.Link(tempName,path);err!=nil { return fmt.Errorf("publish report without overwrite: %w",err) }
	return nil
}

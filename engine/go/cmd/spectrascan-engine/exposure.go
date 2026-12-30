package main

import (
 "bytes"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"

 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
 "github.com/itswanheda/spectrascan/engine/go/internal/exposure"
)

const maxExposureInputBytes = 32 << 20

func runExposure(args []string,stdout,stderr io.Writer)int {
 flags:=flag.NewFlagSet("exposure",flag.ContinueOnError);flags.SetOutput(stderr)
 inputPath:=flags.String("input","","K2–K5 discovery JSON report")
 feedPath:=flags.String("vulnerability-feed","","optional versioned vulnerability feed JSON")
 outputPath:=flags.String("output","-","exposure JSON output path, or - for stdout")
 overwrite:=flags.Bool("overwrite",false,"atomically replace an existing report file")
 if err:=flags.Parse(args);err!=nil{if errors.Is(err,flag.ErrHelp){return 0};return 2}
 if flags.NArg()!=0||*inputPath==""{fmt.Fprintln(stderr,"exposure requires --input and accepts no positional arguments");return 2}
 reportBytes,err:=readBoundedRegularFile(*inputPath,maxExposureInputBytes);if err!=nil{fmt.Fprintf(stderr,"read discovery report: %v\n",err);return 2}
 var report discovery.Report
 dec:=json.NewDecoder(bytes.NewReader(reportBytes));if err:=dec.Decode(&report);err!=nil{fmt.Fprintf(stderr,"decode discovery report: %v\n",err);return 2};if err:=dec.Decode(new(any));err!=io.EOF{fmt.Fprintln(stderr,"discovery report must contain one JSON value");return 2}
 feed:=exposure.Feed{Version:"1.0",Vulnerabilities:[]exposure.Vulnerability{}}
 if *feedPath!=""{
  data,readErr:=readBoundedRegularFile(*feedPath,maxExposureInputBytes);if readErr!=nil{fmt.Fprintf(stderr,"read vulnerability feed: %v\n",readErr);return 2}
  decoder:=json.NewDecoder(bytes.NewReader(data));decoder.DisallowUnknownFields()
  if err:=decoder.Decode(&feed);err!=nil{fmt.Fprintf(stderr,"decode vulnerability feed: %v\n",err);return 2}
  if err:=decoder.Decode(new(any));err!=io.EOF{fmt.Fprintln(stderr,"vulnerability feed must contain one JSON object");return 2}
 }
 result,err:=exposure.Analyze(report,feed);if err!=nil{fmt.Fprintf(stderr,"exposure analysis rejected: %v\n",err);return 2}
 data,err:=json.MarshalIndent(result,"","  ");if err!=nil{fmt.Fprintf(stderr,"encode exposure report: %v\n",err);return 1};data=append(data,'\n')
 if *outputPath=="-" {if _,err:=stdout.Write(data);err!=nil{fmt.Fprintf(stderr,"write exposure report: %v\n",err);return 1}} else if err:=writeReport(*outputPath,data,*overwrite);err!=nil{fmt.Fprintf(stderr,"write exposure report: %v\n",err);return 1}
 fmt.Fprintf(stderr,"Exposure analysis complete: assets=%d confirmed-services=%d unexpected-services=%d tls-findings=%d vulnerability-leads=%d unmatched-feed-records=%d\n",result.Summary.Assets,result.Summary.ConfirmedServices,result.Summary.UnexpectedServices,result.Summary.TLSConfigurationFindings,result.Summary.VulnerabilityLeads,result.Summary.UnmatchedVulnerabilities)
 return 0
}

func readBoundedRegularFile(path string,limit int64)([]byte,error){
 info,err:=os.Lstat(path);if err!=nil{return nil,err}
 if info.Mode()&os.ModeSymlink!=0||!info.Mode().IsRegular(){return nil,fmt.Errorf("input must be a regular non-symlink file")}
 if info.Size()<1||info.Size()>limit{return nil,fmt.Errorf("input size must be between 1 and %d bytes",limit)}
 f,err:=os.Open(path);if err!=nil{return nil,err};defer f.Close()
 data,err:=io.ReadAll(io.LimitReader(f,limit+1));if err!=nil{return nil,err};if int64(len(data))>limit{return nil,fmt.Errorf("input exceeds %d bytes",limit)}
 return data,nil
}

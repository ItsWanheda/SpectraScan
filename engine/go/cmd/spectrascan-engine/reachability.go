package main

import (
 "bytes"
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
 "github.com/itswanheda/spectrascan/engine/go/internal/reachability"
 "github.com/itswanheda/spectrascan/engine/go/internal/secureio"
)

func runReachability(args []string,stdout,stderr io.Writer)int {
 flags:=flag.NewFlagSet("reachability",flag.ContinueOnError);flags.SetOutput(stderr)
 input:=flags.String("input","","versioned discovery JSON report")
 output:=flags.String("output","-","reachability JSON output path, or - for stdout")
 overwrite:=flags.Bool("overwrite",false,"atomically replace an existing report file")
 if err:=flags.Parse(args);err!=nil{return 2};if flags.NArg()!=0||*input==""{fmt.Fprintln(stderr,"reachability requires --input");return 2}
 data,err:=readBoundedRegularFile(*input,maxExposureInputBytes);if err!=nil{fmt.Fprintf(stderr,"read discovery report: %v\n",err);return 2}
 if err:=secureio.ValidateJSON(data);err!=nil{fmt.Fprintf(stderr,"discovery report JSON rejected: %v\n",err);return 2}
 var report discovery.Report;dec:=json.NewDecoder(bytes.NewReader(data));dec.DisallowUnknownFields();if err:=dec.Decode(&report);err!=nil{fmt.Fprintf(stderr,"decode discovery report: %v\n",err);return 2};if err:=dec.Decode(new(any));err!=io.EOF{fmt.Fprintln(stderr,"discovery report must contain one JSON value");return 2}
 result,err:=reachability.Analyze(report);if err!=nil{fmt.Fprintf(stderr,"reachability analysis rejected: %v\n",err);return 2}
 encoded,err:=json.MarshalIndent(result,"","  ");if err!=nil{fmt.Fprintf(stderr,"encode reachability report: %v\n",err);return 1};encoded=append(encoded,'\n')
 if *output=="-"{if _,err:=stdout.Write(encoded);err!=nil{fmt.Fprintf(stderr,"write report: %v\n",err);return 1}}else if err:=writeReport(*output,encoded,*overwrite);err!=nil{fmt.Fprintf(stderr,"write report: %v\n",err);return 1}
 fmt.Fprintf(stderr,"Reachability analysis complete: nodes=%d edges=%d paths=%d\n",len(result.Nodes),len(result.Edges),len(result.Paths));return 0
}

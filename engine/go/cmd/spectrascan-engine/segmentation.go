package main

import (
 "bytes"
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "github.com/itswanheda/spectrascan/engine/go/internal/discovery"
 "github.com/itswanheda/spectrascan/engine/go/internal/segmentation"
 "github.com/itswanheda/spectrascan/engine/go/internal/secureio"
)
func runSegmentation(args []string,stdout,stderr io.Writer)int{
 fs:=flag.NewFlagSet("segmentation",flag.ContinueOnError);fs.SetOutput(stderr)
 input:=fs.String("input","","versioned discovery JSON report");output:=fs.String("output","-","segmentation JSON output path, or - for stdout");overwrite:=fs.Bool("overwrite",false,"atomically replace an existing report file")
 if err:=fs.Parse(args);err!=nil{return 2};if fs.NArg()!=0||*input==""{fmt.Fprintln(stderr,"segmentation requires --input");return 2}
 data,err:=readBoundedRegularFile(*input,maxExposureInputBytes);if err!=nil{fmt.Fprintf(stderr,"read discovery report: %v\n",err);return 2}
 if err:=secureio.ValidateJSON(data);err!=nil{fmt.Fprintf(stderr,"discovery report JSON rejected: %v\n",err);return 2}
 var report discovery.Report;dec:=json.NewDecoder(bytes.NewReader(data));dec.DisallowUnknownFields();if err:=dec.Decode(&report);err!=nil{fmt.Fprintf(stderr,"decode discovery report: %v\n",err);return 2};if err:=dec.Decode(new(any));err!=io.EOF{fmt.Fprintln(stderr,"discovery report must contain one JSON value");return 2}
 result,err:=segmentation.Analyze(report);if err!=nil{fmt.Fprintf(stderr,"segmentation analysis rejected: %v\n",err);return 2}
 encoded,err:=json.MarshalIndent(result,"","  ");if err!=nil{fmt.Fprintf(stderr,"encode segmentation report: %v\n",err);return 1};encoded=append(encoded,'\n')
 if *output=="-"{if _,err:=stdout.Write(encoded);err!=nil{fmt.Fprintf(stderr,"write report: %v\n",err);return 1}}else if err:=writeReport(*output,encoded,*overwrite);err!=nil{fmt.Fprintf(stderr,"write report: %v\n",err);return 1}
 fmt.Fprintf(stderr,"Segmentation analysis complete: segments=%d hosts=%d memberships=%d overlaps=%d\n",result.Summary.Segments,result.Summary.Hosts,len(result.Memberships),result.Summary.OverlappingPrefixes);return 0
}

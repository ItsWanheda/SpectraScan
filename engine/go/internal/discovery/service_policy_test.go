package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServicePolicyEvaluatesExactHostAndPort(t *testing.T) {
	path:=filepath.Join(t.TempDir(),"services.json")
	data:=[]byte(`{"version":"1.0","allowed":[{"address":"192.0.2.10","port":443},{"address":"2001:db8::10","port":8443}]}`)
	if err:=os.WriteFile(path,data,0600);err!=nil{t.Fatal(err)}
	policy,err:=LoadServicePolicy(path)
	if err!=nil{t.Fatal(err)}
	if got:=policy.Evaluate("192.0.2.10",443);got!="expected"{t.Fatalf("expected endpoint status=%s",got)}
	if got:=policy.Evaluate("192.0.2.10",22);got!="unexpected"{t.Fatalf("unexpected port status=%s",got)}
	if got:=policy.Evaluate("192.0.2.11",443);got!="unexpected"{t.Fatalf("unexpected host status=%s",got)}
	if got:=(*ServicePolicy)(nil).Evaluate("192.0.2.10",443);got!="not_evaluated"{t.Fatalf("missing baseline status=%s",got)}
}
func TestServicePolicyRejectsDuplicateAndUnknownFields(t *testing.T) {
	for name,data:=range map[string]string{
		"duplicate json key":`{"version":"1.0","version":"1.0","allowed":[{"address":"192.0.2.1","port":443}]}`,
		"duplicate":`{"version":"1.0","allowed":[{"address":"192.0.2.1","port":443},{"address":"192.0.2.1","port":443}]}`,
		"unknown":`{"version":"1.0","allowed":[{"address":"192.0.2.1","port":443}],"wildcard":true}`,
		"invalid port":`{"version":"1.0","allowed":[{"address":"192.0.2.1","port":0}]}`,
	} {
		t.Run(name,func(t *testing.T){
			path:=filepath.Join(t.TempDir(),"policy.json")
			if err:=os.WriteFile(path,[]byte(data),0600);err!=nil{t.Fatal(err)}
			if _,err:=LoadServicePolicy(path);err==nil{t.Fatal("invalid policy accepted")}
		})
	}
}

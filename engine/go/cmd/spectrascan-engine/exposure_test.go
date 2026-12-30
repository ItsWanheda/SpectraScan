package main

import (
 "bytes"
 "os"
 "path/filepath"
 "strings"
 "testing"
)
func TestExposureCLIRequiresInput(t *testing.T){var out,errOut bytes.Buffer;if code:=runExposure(nil,&out,&errOut);code!=2||!strings.Contains(errOut.String(),"requires --input"){t.Fatalf("code=%d stderr=%s",code,errOut.String())}}
func TestExposureCLIRejectsSymlinkInput(t *testing.T){
 dir:=t.TempDir();target:=filepath.Join(dir,"target.json");if err:=os.WriteFile(target,[]byte("{}"),0600);err!=nil{t.Fatal(err)}
 link:=filepath.Join(dir,"link.json");if err:=os.Symlink(target,link);err!=nil{t.Skip("symlink unavailable")}
 var out,errOut bytes.Buffer;if code:=runExposure([]string{"--input",link},&out,&errOut);code!=2||!strings.Contains(errOut.String(),"non-symlink"){t.Fatalf("code=%d stderr=%s",code,errOut.String())}
}
func TestExposureCLIRejectsMalformedReport(t *testing.T){
 path:=filepath.Join(t.TempDir(),"input.json");if err:=os.WriteFile(path,[]byte("{"),0600);err!=nil{t.Fatal(err)}
 var out,errOut bytes.Buffer;if code:=runExposure([]string{"--input",path},&out,&errOut);code!=2{t.Fatalf("code=%d stderr=%s",code,errOut.String())}
}

func TestExposureCLIRejectsDuplicateJSONKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.json")
	data := []byte(`{"schema":"spectrascan-discovery/1.0","schema":"other"}`)
	if err := os.WriteFile(path, data, 0600); err != nil { t.Fatal(err) }
	var out, errOut bytes.Buffer
	if code := runExposure([]string{"--input", path}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "duplicate key") {
		t.Fatalf("code=%d stderr=%s", code, errOut.String())
	}
}

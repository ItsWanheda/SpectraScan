package discovery

import (
	"os"
	"path/filepath"
	"testing"
)
func TestNormalizeMACAndOUIResolution(t *testing.T) {
	path:=filepath.Join(t.TempDir(),"oui.csv")
	if err:=os.WriteFile(path,[]byte("00:11:22,Example Networks\nAABBCC,Example Devices\n"),0600);err!=nil { t.Fatal(err) }
	db,err:=LoadOUIDatabase(path);if err!=nil { t.Fatal(err) }
	if got:=NormalizeMAC("00-11-22-33-44-55");got!="00:11:22:33:44:55" { t.Fatalf("normalized=%s",got) }
	if got:=db.Lookup("00:11:22:33:44:55");got!="Example Networks" { t.Fatalf("vendor=%s",got) }
}

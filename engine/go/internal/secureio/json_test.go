package secureio

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateJSONRejectsDuplicateKeysAtEveryDepth(t *testing.T) {
	for name, input := range map[string]string{"top": `{"authorized":false,"authorized":true}`, "nested": `{"scope":{"network":"192.0.2.0/24","network":"0.0.0.0/0"}}`, "escaped": `{"a":1,"\u0061":2}`} {
		t.Run(name, func(t *testing.T) { if err := ValidateJSON([]byte(input)); err == nil { t.Fatal("duplicate JSON key accepted") } })
	}
}

func TestValidateJSONRejectsTrailingInvalidAndDeepInput(t *testing.T) {
	for name, input := range map[string][]byte{"multiple": []byte(`{}{}`), "utf8": {0xff, 0xfe}, "trailing": []byte(`{} trailing`)} {
		t.Run(name, func(t *testing.T) { if err := ValidateJSON(input); err == nil { t.Fatal("invalid JSON accepted") } })
	}
	deep := strings.Repeat("[", maxJSONDepth+2) + "0" + strings.Repeat("]", maxJSONDepth+2)
	if err := ValidateJSON([]byte(deep)); err == nil { t.Fatal("excessive nesting accepted") }
}

func TestReadRegularFileRejectsSymlinkAndBoundsInput(t *testing.T) {
	dir := t.TempDir(); target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil { t.Fatal(err) }
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err == nil { if _, err := ReadRegularFile(link, 1024); err == nil { t.Fatal("symlink accepted") } }
	if _, err := ReadRegularFile(target, 1); err == nil { t.Fatal("oversized input accepted") }
	data, err := ReadRegularFile(target, 2); if err != nil { t.Fatal(err) }; if string(data) != "{}" { t.Fatalf("data=%q", data) }
}

func TestReadRegularFileRejectsNonRegularInput(t *testing.T) { if _, err := ReadRegularFile(t.TempDir(), 1024); err == nil { t.Fatal("directory accepted") } }
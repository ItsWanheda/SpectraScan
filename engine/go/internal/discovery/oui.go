package discovery

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

const maxOUIDatabaseBytes = 16 << 20
var ouiPattern = regexp.MustCompile(`(?i)^[0-9a-f]{6}$`)

type OUIDatabase struct { vendors map[string]string }

func LoadOUIDatabase(path string) (*OUIDatabase,error) {
	if strings.TrimSpace(path)=="" { return &OUIDatabase{vendors:map[string]string{}},nil }
	info,err:=os.Lstat(path)
	if err!=nil { return nil,fmt.Errorf("stat OUI database: %w",err) }
	if info.Mode()&os.ModeSymlink!=0 || !info.Mode().IsRegular() { return nil,fmt.Errorf("OUI database must be a regular non-symlink file") }
	if info.Size()<=0 || info.Size()>maxOUIDatabaseBytes { return nil,fmt.Errorf("OUI database must be between 1 byte and %d bytes",maxOUIDatabaseBytes) }
	file,err:=os.Open(path); if err!=nil { return nil,err }; defer file.Close()
	reader:=csv.NewReader(io.LimitReader(file,maxOUIDatabaseBytes+1))
	reader.FieldsPerRecord=-1
	db:=&OUIDatabase{vendors:make(map[string]string)}
	for row:=0; row<100000; row++ {
		record,readErr:=reader.Read()
		if readErr==io.EOF { break }
		if readErr!=nil { return nil,fmt.Errorf("parse OUI CSV row %d: %w",row+1,readErr) }
		if len(record)<2 { continue }
		prefix:=normalizeOUIPrefix(record[0])
		vendor:=strings.TrimSpace(record[1])
		if !ouiPattern.MatchString(prefix) || vendor=="" {
			if row==0 && (strings.Contains(strings.ToLower(record[0]),"oui") || strings.Contains(strings.ToLower(record[0]),"prefix")) { continue }
			continue
		}
		if len(vendor)>200 { return nil,fmt.Errorf("OUI vendor name on row %d is too long",row+1) }
		if existing,ok:=db.vendors[prefix];ok && existing!=vendor { return nil,fmt.Errorf("conflicting vendor assignments for OUI %s",prefix) }
		db.vendors[prefix]=vendor
	}
	if len(db.vendors)==0 { return nil,fmt.Errorf("OUI database contains no valid assignments") }
	return db,nil
}

func normalizeOUIPrefix(value string) string {
	var result strings.Builder
	for _,r:=range strings.ToUpper(strings.TrimSpace(value)) {
		if (r>='0'&&r<='9')||(r>='A'&&r<='F') { result.WriteRune(r) }
	}
	if result.Len()<6 { return "" }
	return result.String()[:6]
}

func (db *OUIDatabase) Lookup(mac string) string {
	if db==nil { return "" }
	normalized:=NormalizeMAC(mac)
	if normalized=="" { return "" }
	prefix:=strings.ReplaceAll(normalized,":","")
	return db.vendors[prefix[:6]]
}

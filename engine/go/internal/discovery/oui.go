package discovery

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/itswanheda/spectrascan/engine/go/internal/secureio"
)

const maxOUIDatabaseBytes = 16 << 20
const maxOUIRecords = 100000
var ouiPattern = regexp.MustCompile(`(?i)^[0-9a-f]{6}$`)

type OUIDatabase struct { vendors map[string]string }

func LoadOUIDatabase(path string) (*OUIDatabase, error) {
	if strings.TrimSpace(path) == "" { return &OUIDatabase{vendors: map[string]string{}}, nil }
	data, err := secureio.ReadRegularFile(path, maxOUIDatabaseBytes)
	if err != nil { return nil, fmt.Errorf("read OUI database: %w", err) }
	reader := csv.NewReader(bytes.NewReader(data))
	reader.FieldsPerRecord = -1
	db := &OUIDatabase{vendors: make(map[string]string)}
	for row := 1; ; row++ {
		record, readErr := reader.Read()
		if readErr == io.EOF { break }
		if readErr != nil { return nil, fmt.Errorf("parse OUI CSV row %d: %w", row, readErr) }
		if row > maxOUIRecords { return nil, fmt.Errorf("OUI database exceeds the %d-record limit", maxOUIRecords) }
		if len(record) < 2 { continue }
		prefix := normalizeOUIPrefix(record[0])
		vendor := strings.TrimSpace(record[1])
		if !ouiPattern.MatchString(prefix) || vendor == "" {
			if row == 1 && (strings.Contains(strings.ToLower(record[0]), "oui") || strings.Contains(strings.ToLower(record[0]), "prefix")) { continue }
			continue
		}
		if len(vendor) > 200 { return nil, fmt.Errorf("OUI vendor name on row %d is too long", row) }
		if existing, ok := db.vendors[prefix]; ok && existing != vendor { return nil, fmt.Errorf("conflicting vendor assignments for OUI %s", prefix) }
		db.vendors[prefix] = vendor
	}
	if len(db.vendors) == 0 { return nil, fmt.Errorf("OUI database contains no valid assignments") }
	return db, nil
}

// normalizeOUIPrefix accepts exactly six hex digits and conventional separators.
func normalizeOUIPrefix(value string) string {
	var result strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(value)) {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'F': result.WriteRune(r)
		case r == ':' || r == '-' || r == '.': continue
		default: return ""
		}
	}
	if result.Len() != 6 { return "" }
	return result.String()
}

func (db *OUIDatabase) Lookup(mac string) string {
	if db == nil { return "" }
	normalized := NormalizeMAC(mac)
	if normalized == "" { return "" }
	prefix := strings.ReplaceAll(normalized, ":", "")
	return db.vendors[prefix[:6]]
}
package secureio

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

const maxJSONDepth = 128

// ReadRegularFile reads one bounded regular file. It rejects symlinks and
// verifies the opened file against path metadata observed after opening.
func ReadRegularFile(path string, limit int64) ([]byte, error) {
	if path == "" { return nil, fmt.Errorf("file path is required") }
	if limit < 1 { return nil, fmt.Errorf("file size limit must be positive") }
	before, err := os.Lstat(path)
	if err != nil { return nil, err }
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() { return nil, fmt.Errorf("input must be a regular non-symlink file") }
	if before.Size() < 1 || before.Size() > limit { return nil, fmt.Errorf("input size must be between 1 and %d bytes", limit) }
	file, err := os.Open(path)
	if err != nil { return nil, err }
	defer file.Close()
	opened, err := file.Stat()
	if err != nil { return nil, err }
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) { return nil, fmt.Errorf("input file changed while being opened") }
	current, err := os.Lstat(path)
	if err != nil { return nil, err }
	if current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(opened, current) { return nil, fmt.Errorf("input path changed while being opened") }
	if opened.Size() < 1 || opened.Size() > limit { return nil, fmt.Errorf("input size must be between 1 and %d bytes", limit) }
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil { return nil, err }
	if len(data) == 0 || int64(len(data)) > limit { return nil, fmt.Errorf("input exceeds the %d-byte limit or is empty", limit) }
	return data, nil
}

// ValidateJSON rejects malformed UTF-8, duplicate object keys, excessive
// nesting, and trailing JSON values before domain decoding.
func ValidateJSON(data []byte) error {
	if len(data) == 0 { return fmt.Errorf("JSON input is empty") }
	if !utf8.Valid(data) { return fmt.Errorf("JSON input is not valid UTF-8") }
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := scanValue(decoder, 0); err != nil { return err }
	if _, err := decoder.Token(); err != io.EOF { if err == nil { return fmt.Errorf("JSON input contains more than one value") }; return fmt.Errorf("trailing JSON data: %w", err) }
	return nil
}

func scanValue(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepth { return fmt.Errorf("JSON nesting exceeds the %d-level limit", maxJSONDepth) }
	token, err := decoder.Token()
	if err != nil { return fmt.Errorf("invalid JSON: %w", err) }
	delim, ok := token.(json.Delim)
	if !ok { return nil }
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil { return fmt.Errorf("invalid JSON object key: %w", err) }
			key, ok := keyToken.(string); if !ok { return fmt.Errorf("JSON object key is not a string") }
			if _, exists := seen[key]; exists { return fmt.Errorf("JSON object contains duplicate key %q", key) }
			seen[key] = struct{}{}
			if err := scanValue(decoder, depth+1); err != nil { return err }
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') { return fmt.Errorf("invalid JSON object terminator") }
	case '[':
		for decoder.More() { if err := scanValue(decoder, depth+1); err != nil { return err } }
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') { return fmt.Errorf("invalid JSON array terminator") }
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
	return nil
}
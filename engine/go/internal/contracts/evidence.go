package contracts

import (
	"fmt"
	"math"
	"strings"
)

type Classification string

const (
	Observed Classification = "observed"
	Inferred Classification = "inferred"
	Unidentified Classification = "unidentified"
)

type EvidenceRecord struct {
	Source string `json:"source"`
	Method string `json:"method"`
	ObservedAt string `json:"observed_at,omitempty"`
	Details map[string]any `json:"details"`
}

// ValidateObservation matches the canonical Python evidence-quality rules.
func ValidateObservation(classification Classification, confidence *float64, evidence []EvidenceRecord) error {
	switch classification { case Observed, Inferred, Unidentified: default: return fmt.Errorf("unsupported classification %q", classification) }
	if classification == Observed && len(evidence) == 0 { return fmt.Errorf("observed data requires evidence provenance") }
	if confidence != nil && (math.IsNaN(*confidence) || math.IsInf(*confidence, 0) || *confidence < 0 || *confidence > 1) { return fmt.Errorf("confidence must be finite and between 0 and 1") }
	for i, item := range evidence {
		if strings.TrimSpace(item.Source) == "" || strings.TrimSpace(item.Method) == "" { return fmt.Errorf("evidence record %d requires source and method", i) }
	}
	return nil
}

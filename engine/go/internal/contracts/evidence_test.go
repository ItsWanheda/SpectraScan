package contracts

import "testing"
func TestObservedRequiresEvidence(t *testing.T) { if ValidateObservation(Observed,nil,nil)==nil { t.Fatal("observed data without provenance accepted") } }
func TestInferredMayBeUnverified(t *testing.T) { if err:=ValidateObservation(Inferred,nil,nil); err!=nil { t.Fatal(err) } }
func TestConfidenceBounds(t *testing.T) { n:=1.1; if ValidateObservation(Inferred,&n,nil)==nil { t.Fatal("invalid confidence accepted") } }
func TestEvidenceFieldsRequired(t *testing.T) { e:=[]EvidenceRecord{{Source:"collector"}}; if ValidateObservation(Observed,nil,e)==nil { t.Fatal("incomplete evidence accepted") } }

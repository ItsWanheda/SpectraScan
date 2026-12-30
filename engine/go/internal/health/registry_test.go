package health

import (
	"context"
	"errors"
	"testing"
)

func TestHealthAggregationAndOrdering(t *testing.T) {
	r := NewRegistry()
	_ = r.Register("zeta",func(context.Context)error{return nil})
	_ = r.Register("alpha",func(context.Context)error{return errors.New("unavailable")})
	s := r.Check(context.Background())
	if s.Status != StatusDegraded || s.Checks[0].Name != "alpha" { t.Fatalf("unexpected snapshot: %+v",s) }
}
func TestNoChecksIsUnknown(t *testing.T) {
	if NewRegistry().Check(context.Background()).Status != StatusUnknown { t.Fatal("empty registry must be unknown") }
}
func TestPanicIsDegraded(t *testing.T) {
	r := NewRegistry()
	_ = r.Register("panic",func(context.Context)error{panic("boom")})
	if r.Check(context.Background()).Status != StatusDegraded { t.Fatal("panic not contained") }
}
func TestNilContextIsDegraded(t *testing.T) {
	r := NewRegistry()
	_ = r.Register("context",func(context.Context)error{return nil})
	if r.Check(nil).Status != StatusDegraded { t.Fatal("nil context must not panic or report healthy") }
}

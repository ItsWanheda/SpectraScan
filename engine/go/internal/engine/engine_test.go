package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

type fake struct {
	name string
	events *[]string
	startErr error
	stopErr error
}

func (f fake) Name() string { return f.name }
func (f fake) Start(context.Context) error {
	*f.events = append(*f.events, "start:"+f.name)
	return f.startErr
}
func (f fake) Stop(context.Context) error {
	*f.events = append(*f.events, "stop:"+f.name)
	return f.stopErr
}
func newEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := New(2*time.Second)
	if err != nil { t.Fatal(err) }
	return e
}

func TestLifecycleReverseStop(t *testing.T) {
	events := []string{}
	e := newEngine(t)
	_ = e.Register(fake{name:"one",events:&events})
	_ = e.Register(fake{name:"two",events:&events})
	if err := e.Start(context.Background()); err != nil { t.Fatal(err) }
	if err := e.Shutdown(context.Background()); err != nil { t.Fatal(err) }
	want := []string{"start:one","start:two","stop:two","stop:one"}
	if !reflect.DeepEqual(events,want) { t.Fatalf("%v != %v",events,want) }
}

func TestStartupFailureRollsBack(t *testing.T) {
	events := []string{}
	e := newEngine(t)
	_ = e.Register(fake{name:"one",events:&events})
	_ = e.Register(fake{name:"two",events:&events,startErr:errors.New("fail")})
	if err := e.Start(context.Background()); err == nil { t.Fatal("expected failure") }
	want := []string{"start:one","start:two","stop:one"}
	if !reflect.DeepEqual(events,want) { t.Fatalf("%v != %v",events,want) }
}

func TestFailedShutdownCanBeRetried(t *testing.T) {
	events := []string{}
	e := newEngine(t)
	stopFailure := true
	component := retryableFake{events:&events, shouldFail:&stopFailure}
	if err := e.Register(component); err != nil { t.Fatal(err) }
	if err := e.Start(context.Background()); err != nil { t.Fatal(err) }
	if err := e.Shutdown(context.Background()); err == nil { t.Fatal("expected first stop to fail") }
	if e.State() != StateFailed { t.Fatalf("state=%s",e.State()) }
	stopFailure = false
	if err := e.Shutdown(context.Background()); err != nil { t.Fatal(err) }
	if e.State() != StateStopped { t.Fatalf("state=%s",e.State()) }
	if got := events[len(events)-1]; got != "stop:retryable" { t.Fatalf("last event=%s",got) }
}

type retryableFake struct { events *[]string; shouldFail *bool }
func (f retryableFake) Name() string { return "retryable" }
func (f retryableFake) Start(context.Context) error { *f.events=append(*f.events,"start:retryable"); return nil }
func (f retryableFake) Stop(context.Context) error {
	*f.events=append(*f.events,"stop:retryable")
	if *f.shouldFail { return errors.New("temporary stop failure") }
	return nil
}

func TestDuplicateAndLateRegistration(t *testing.T) {
	events := []string{}
	e := newEngine(t)
	c := fake{name:"one",events:&events}
	if err := e.Register(c); err != nil { t.Fatal(err) }
	if e.Register(c) == nil { t.Fatal("duplicate accepted") }
	if err := e.Start(context.Background()); err != nil { t.Fatal(err) }
	if e.Register(fake{name:"late",events:&events}) == nil { t.Fatal("late registration accepted") }
}

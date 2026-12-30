package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)
type fake struct { name string; events *[]string; fail error }
func (f fake) Name() string { return f.name }
func (f fake) Start(context.Context) error { *f.events=append(*f.events,"start:"+f.name); return f.fail }
func (f fake) Stop(context.Context) error { *f.events=append(*f.events,"stop:"+f.name); return nil }
func newEngine(t *testing.T)*Engine { t.Helper(); e,err:=New(2*time.Second); if err!=nil { t.Fatal(err) }; return e }
func TestLifecycleReverseStop(t *testing.T) {
	events:=[]string{}; e:=newEngine(t)
	_ = e.Register(fake{name:"one",events:&events}); _ = e.Register(fake{name:"two",events:&events})
	if err:=e.Start(context.Background()); err!=nil { t.Fatal(err) }; if err:=e.Shutdown(context.Background()); err!=nil { t.Fatal(err) }
	want:=[]string{"start:one","start:two","stop:two","stop:one"}; if !reflect.DeepEqual(events,want) { t.Fatalf("%v != %v",events,want) }
}
func TestStartupFailureRollsBack(t *testing.T) {
	events:=[]string{}; e:=newEngine(t); _=e.Register(fake{name:"one",events:&events}); _=e.Register(fake{name:"two",events:&events,fail:errors.New("fail")})
	if err:=e.Start(context.Background()); err==nil { t.Fatal("expected failure") }
	want:=[]string{"start:one","start:two","stop:one"}; if !reflect.DeepEqual(events,want) { t.Fatalf("%v != %v",events,want) }
}
func TestDuplicateAndLateRegistration(t *testing.T) {
	events:=[]string{}; e:=newEngine(t); c:=fake{name:"one",events:&events}
	if err:=e.Register(c); err!=nil { t.Fatal(err) }; if e.Register(c)==nil { t.Fatal("duplicate accepted") }
	if err:=e.Start(context.Background()); err!=nil { t.Fatal(err) }; if e.Register(fake{name:"late",events:&events})==nil { t.Fatal("late registration accepted") }
}

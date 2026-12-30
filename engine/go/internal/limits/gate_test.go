package limits

import (
	"context"
	"errors"
	"testing"
	"time"
)
func TestGateCapacityAndIdempotentRelease(t *testing.T) {
	g,_:=NewGate(1,0); release,err:=g.Acquire(context.Background()); if err!=nil { t.Fatal(err) }
	if _,err:=g.Acquire(context.Background()); !errors.Is(err,ErrQueueFull) { t.Fatalf("got %v",err) }
	release(); release(); if g.Active()!=0 { t.Fatal("slot leaked") }
}
func TestGateWaiterResumes(t *testing.T) {
	g,_:=NewGate(1,1); first,_:=g.Acquire(context.Background()); acquired:=make(chan func(),1)
	go func(){ r,err:=g.Acquire(context.Background()); if err==nil { acquired<-r } }()
	deadline:=time.Now().Add(time.Second); for g.Waiting()!=1 && time.Now().Before(deadline) { time.Sleep(time.Millisecond) }; first()
	select { case r:=<-acquired: r(); case <-time.After(time.Second): t.Fatal("waiter did not acquire slot") }
}
func TestGateCancellation(t *testing.T) {
	g,_:=NewGate(1,1); r,_:=g.Acquire(context.Background()); defer r()
	ctx,cancel:=context.WithCancel(context.Background()); cancel()
	if _,err:=g.Acquire(ctx); !errors.Is(err,context.Canceled) { t.Fatalf("got %v",err) }
}

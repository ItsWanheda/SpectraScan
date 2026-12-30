package limits

import (
	"context"
	"errors"
	"sync"
)

var ErrQueueFull = errors.New("engine work queue is full")

// Gate bounds active work and waiting callers. maxWaiters=0 means fail-fast.
type Gate struct {
	slots chan struct{}
	maxWaiters int
	mu sync.Mutex
	waiters int
}
func NewGate(maxActive, maxWaiters int) (*Gate, error) {
	if maxActive < 1 || maxWaiters < 0 { return nil, errors.New("invalid active or waiting limit") }
	return &Gate{slots: make(chan struct{}, maxActive), maxWaiters: maxWaiters}, nil
}
func (g *Gate) Acquire(ctx context.Context) (func(), error) {
	if ctx == nil { return nil, errors.New("context is required") }
	if err := ctx.Err(); err != nil { return nil, err }
	select { case g.slots <- struct{}{}: return g.release(), nil; default: }
	g.mu.Lock()
	if g.waiters >= g.maxWaiters { g.mu.Unlock(); return nil, ErrQueueFull }
	g.waiters++; g.mu.Unlock()
	defer func() { g.mu.Lock(); g.waiters--; g.mu.Unlock() }()
	select { case g.slots <- struct{}{}: return g.release(), nil; case <-ctx.Done(): return nil, ctx.Err() }
}
func (g *Gate) release() func() {
	var once sync.Once
	return func() { once.Do(func() { <-g.slots }) }
}
func (g *Gate) Active() int { return len(g.slots) }
func (g *Gate) Waiting() int { g.mu.Lock(); defer g.mu.Unlock(); return g.waiters }

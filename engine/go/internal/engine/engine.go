package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

type State string

const (
	StateNew      State = "new"
	StateStarting State = "starting"
	StateRunning  State = "running"
	StateStopping State = "stopping"
	StateStopped  State = "stopped"
	StateFailed   State = "failed"
)

type Component interface {
	Name() string
	Start(context.Context) error
	Stop(context.Context) error
}

type Engine struct {
	mu              sync.Mutex
	state           State
	components      []Component
	started         []Component
	shutdownTimeout time.Duration
}

func New(timeout time.Duration) (*Engine, error) {
	if timeout < time.Second || timeout > 5*time.Minute {
		return nil, fmt.Errorf("shutdown timeout must be between 1s and 5m")
	}
	return &Engine{state: StateNew, shutdownTimeout: timeout}, nil
}

func (e *Engine) Register(c Component) error {
	if c == nil || c.Name() == "" {
		return errors.New("component and name are required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != StateNew {
		return errors.New("components can only be registered before start")
	}
	for _, old := range e.components {
		if old.Name() == c.Name() {
			return fmt.Errorf("component %q already registered", c.Name())
		}
	}
	e.components = append(e.components, c)
	return nil
}

func (e *Engine) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

func (e *Engine) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("start context is required")
	}
	e.mu.Lock()
	if e.state != StateNew {
		state := e.state
		e.mu.Unlock()
		return fmt.Errorf("cannot start engine in state %q", state)
	}
	e.state = StateStarting
	components := append([]Component(nil), e.components...)
	e.mu.Unlock()

	started := make([]Component, 0, len(components))
	for _, c := range components {
		if err := ctx.Err(); err != nil {
			return e.failStart(started, err)
		}
		if err := c.Start(ctx); err != nil {
			return e.failStart(started, fmt.Errorf("start %s: %w", c.Name(), err))
		}
		started = append(started, c)
	}
	e.mu.Lock()
	e.started = started
	e.state = StateRunning
	e.mu.Unlock()
	return nil
}

func (e *Engine) failStart(started []Component, cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), e.shutdownTimeout)
	defer cancel()
	failedStops := make([]Component, 0)
	var rollback []error
	for i := len(started) - 1; i >= 0; i-- {
		if err := started[i].Stop(ctx); err != nil {
			failedStops = append(failedStops, started[i])
			rollback = append(rollback, fmt.Errorf("rollback %s: %w", started[i].Name(), err))
		}
	}
	// Keep only components whose rollback failed so a later Shutdown can retry.
	for left, right := 0, len(failedStops)-1; left < right; left, right = left+1, right-1 {
		failedStops[left], failedStops[right] = failedStops[right], failedStops[left]
	}
	e.mu.Lock()
	e.started = failedStops
	e.state = StateFailed
	e.mu.Unlock()
	return errors.Join(cause, errors.Join(rollback...))
}

func (e *Engine) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("shutdown context is required")
	}
	e.mu.Lock()
	switch e.state {
	case StateStopped:
		e.mu.Unlock()
		return nil
	case StateNew:
		e.state = StateStopped
		e.mu.Unlock()
		return nil
	case StateRunning, StateFailed:
		e.state = StateStopping
	default:
		state := e.state
		e.mu.Unlock()
		return fmt.Errorf("cannot shut down engine in state %q", state)
	}
	started := append([]Component(nil), e.started...)
	e.mu.Unlock()

	failedStops := make([]Component, 0)
	var failures []error
	for i := len(started) - 1; i >= 0; i-- {
		if err := started[i].Stop(ctx); err != nil {
			failedStops = append(failedStops, started[i])
			failures = append(failures, fmt.Errorf("stop %s: %w", started[i].Name(), err))
		}
	}
	for left, right := 0, len(failedStops)-1; left < right; left, right = left+1, right-1 {
		failedStops[left], failedStops[right] = failedStops[right], failedStops[left]
	}
	e.mu.Lock()
	e.started = failedStops
	if len(failures) == 0 {
		e.state = StateStopped
	} else {
		e.state = StateFailed
	}
	e.mu.Unlock()
	return errors.Join(failures...)
}

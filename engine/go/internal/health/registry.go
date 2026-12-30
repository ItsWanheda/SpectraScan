package health

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

type Status string

const (
	StatusOK       Status = "ok"
	StatusDegraded Status = "degraded"
	StatusUnknown  Status = "unknown"
)

type CheckResult struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Error  string `json:"error,omitempty"`
}

type Snapshot struct {
	Status    Status        `json:"status"`
	CheckedAt time.Time     `json:"checked_at"`
	Checks    []CheckResult `json:"checks"`
}

type Checker func(context.Context) error

type Registry struct {
	mu     sync.RWMutex
	checks map[string]Checker
}

func NewRegistry() *Registry {
	return &Registry{checks: make(map[string]Checker)}
}

func (r *Registry) Register(name string, checker Checker) error {
	if name == "" || checker == nil {
		return fmt.Errorf("health check requires name and checker")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.checks[name]; ok {
		return fmt.Errorf("health check %q already registered", name)
	}
	r.checks[name] = checker
	return nil
}

func (r *Registry) Check(ctx context.Context) Snapshot {
	r.mu.RLock()
	names := make([]string, 0, len(r.checks))
	checks := make(map[string]Checker, len(r.checks))
	for name, fn := range r.checks {
		names = append(names, name)
		checks[name] = fn
	}
	r.mu.RUnlock()
	sort.Strings(names)

	out := Snapshot{Status: StatusOK, CheckedAt: time.Now().UTC(), Checks: make([]CheckResult, 0, len(names))}
	if len(names) == 0 {
		out.Status = StatusUnknown
		return out
	}
	for _, name := range names {
		item := CheckResult{Name: name, Status: StatusOK}
		if ctx == nil {
			item.Status, item.Error = StatusDegraded, "context is required"
		} else if err := ctx.Err(); err != nil {
			item.Status, item.Error = StatusDegraded, err.Error()
		} else if err := safeCheck(ctx, checks[name]); err != nil {
			item.Status, item.Error = StatusDegraded, err.Error()
		}
		if item.Status != StatusOK {
			out.Status = StatusDegraded
		}
		out.Checks = append(out.Checks, item)
	}
	return out
}

func safeCheck(ctx context.Context, fn Checker) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("health check panicked: %v", recovered)
		}
	}()
	return fn(ctx)
}

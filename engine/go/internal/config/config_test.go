package config

import (
	"testing"
	"time"
)
func TestDefaultsValid(t *testing.T) { if err := Defaults().Validate(); err != nil { t.Fatal(err) } }
func TestLoadEnvironment(t *testing.T) {
	values := map[string]string{"SPECTRASCAN_ENGINE_MAX_CONCURRENT_TASKS":"48","SPECTRASCAN_ENGINE_SHUTDOWN_TIMEOUT":"15s","SPECTRASCAN_ENGINE_LOG_LEVEL":"DEBUG"}
	cfg, err := LoadFromEnv(func(k string)(string,bool){ v,ok:=values[k]; return v,ok })
	if err != nil { t.Fatal(err) }
	if cfg.MaxConcurrentTasks != 48 || cfg.ShutdownTimeout != 15*time.Second || cfg.LogLevel != "debug" { t.Fatalf("unexpected config: %+v",cfg) }
}
func TestInvalidConfigRejected(t *testing.T) {
	_, err := LoadFromEnv(func(k string)(string,bool){ if k=="SPECTRASCAN_ENGINE_MAX_CONCURRENT_TASKS" { return "0",true }; return "",false })
	if err == nil { t.Fatal("expected invalid concurrency to fail") }
}

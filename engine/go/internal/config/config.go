package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const prefix = "SPECTRASCAN_ENGINE_"

type Config struct {
	MaxConcurrentTasks int           `json:"max_concurrent_tasks"`
	MaxQueuedTasks     int           `json:"max_queued_tasks"`
	MaxPayloadBytes    int           `json:"max_payload_bytes"`
	ShutdownTimeout    time.Duration `json:"shutdown_timeout"`
	LogLevel           string        `json:"log_level"`
}

func Defaults() Config {
	return Config{
		MaxConcurrentTasks: 32,
		MaxQueuedTasks:     128,
		MaxPayloadBytes:    4 << 20,
		ShutdownTimeout:    10 * time.Second,
		LogLevel:           "info",
	}
}

type LookupEnv func(string) (string, bool)

func LoadFromEnv(lookup LookupEnv) (Config, error) {
	if lookup == nil {
		return Config{}, fmt.Errorf("environment lookup is required")
	}
	c := Defaults()
	var err error
	readInt := func(key string, fallback int) (int, error) {
		raw, ok := lookup(prefix + key)
		if !ok {
			return fallback, nil
		}
		n, parseErr := strconv.Atoi(strings.TrimSpace(raw))
		if parseErr != nil {
			return 0, fmt.Errorf("%s must be an integer: %w", prefix+key, parseErr)
		}
		return n, nil
	}
	if c.MaxConcurrentTasks, err = readInt("MAX_CONCURRENT_TASKS", c.MaxConcurrentTasks); err != nil {
		return Config{}, err
	}
	if c.MaxQueuedTasks, err = readInt("MAX_QUEUED_TASKS", c.MaxQueuedTasks); err != nil {
		return Config{}, err
	}
	if c.MaxPayloadBytes, err = readInt("MAX_PAYLOAD_BYTES", c.MaxPayloadBytes); err != nil {
		return Config{}, err
	}
	if raw, ok := lookup(prefix + "SHUTDOWN_TIMEOUT"); ok {
		c.ShutdownTimeout, err = time.ParseDuration(strings.TrimSpace(raw))
		if err != nil {
			return Config{}, fmt.Errorf("invalid shutdown timeout: %w", err)
		}
	}
	if raw, ok := lookup(prefix + "LOG_LEVEL"); ok {
		c.LogLevel = strings.ToLower(strings.TrimSpace(raw))
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) Validate() error {
	if c.MaxConcurrentTasks < 1 || c.MaxConcurrentTasks > 4096 {
		return fmt.Errorf("max concurrent tasks must be between 1 and 4096")
	}
	if c.MaxQueuedTasks < 0 || c.MaxQueuedTasks > 65536 {
		return fmt.Errorf("max queued tasks must be between 0 and 65536")
	}
	if c.MaxPayloadBytes < 1024 || c.MaxPayloadBytes > 64<<20 {
		return fmt.Errorf("max payload bytes must be between 1024 and 67108864")
	}
	if c.ShutdownTimeout < time.Second || c.ShutdownTimeout > 5*time.Minute {
		return fmt.Errorf("shutdown timeout must be between 1s and 5m")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("unsupported log level %q", c.LogLevel)
	}
	return nil
}

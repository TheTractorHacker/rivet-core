//go:build !linux && !windows

package restricted

import (
	"log/slog"

	"rivetit-agent/internal/store"
)

// Options configure the runner.
type Options struct {
	Log            *slog.Logger
	WindowsEnabled bool
	Store          *store.Store
}

// New returns nil: this build does not implement the restricted context (a restricted job is refused, context_unsupported).
func New(Options) Runner { return nil }

// MaybeHelper does nothing on this system (the launch helper is Linux's).
func MaybeHelper() {}

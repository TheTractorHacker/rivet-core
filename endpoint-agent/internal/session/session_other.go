//go:build !linux && !windows

package session

// System is the provider of this OS: nothing can be discovered here (the current_user context is not offered).
func System() Provider { return none{} }

type none struct{}

func (none) Discover() (List, error) { return List{}, nil }

// LogindPresent is false here.
func LogindPresent() bool { return false }

// Available is false here.
func Available() bool { return false }

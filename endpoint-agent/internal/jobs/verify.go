package jobs

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"rivetit-agent/internal/api"
)

// Verification errors. Callers must not execute a job unless Verify is nil.
var (
	ErrBadSignature = errors.New("job signature invalid")
	ErrExpired      = errors.New("job expired")
	ErrWrongDevice  = errors.New("job is scoped to a different device")
	ErrInvalidJob   = errors.New("job malformed")
	// ErrContextUnsupported: an authentic job asks for an execution context this agent does not implement (or one it does not know). It is
	// refused, never run as root/SYSTEM instead.
	ErrContextUnsupported = errors.New("execution context not supported by this agent")
	// ErrContextJobType: an authentic job asks for a non-system execution context for a job type that is not a script. Only a script runs as
	// another identity; every other type (reboot, collect, the remote tools including file_put, MeshCentral, patching, software) is carried out
	// by the agent itself, as root/SYSTEM, so it is refused instead (EXEC-B1-4).
	ErrContextJobType = errors.New("only a script job can run in a non-system execution context")
	// errUnauthenticated marks an ErrInvalidJob found before the signature could be checked (the object cannot even be canonicalised): the
	// job is not known to come from the server, so its refusal is reported but never recorded as the job's outcome.
	errUnauthenticated = errors.New("signature not checked")
)

// Execution contexts of a signed job (the frozen contract). A job without execution_context is a system job; the server adds the member only
// for the other two, so legacy jobs and their signatures are unchanged.
const (
	ContextSystem      = "system"
	ContextRestricted  = "restricted"
	ContextCurrentUser = "current_user"
)

// Hard limits applied after the signature has been verified.
const (
	MinTimeoutS           = 1
	MaxTimeoutS           = 3600
	DefaultTimeoutS       = 300
	DefaultMaxOutputBytes = 64 << 10
	HardMaxOutputBytes    = 1 << 20
	MaxScriptBytes        = 256 << 10
	MaxParamsBytes        = 64 << 10
	futureSkew            = 5 * time.Minute
)

// Verifier checks a job against the pinned signing key BEFORE anything runs.
//
// PublicKey and DeviceID may be set directly before the Verifier is shared. Once other goroutines verify with it, change them only through SetKey and
// SetDevice: the verify methods read both under the same lock (CORE-DS-52).
type Verifier struct {
	PublicKey ed25519.PublicKey
	DeviceID  string
	Now       func() time.Time // skew-corrected clock
	// Contexts are the execution contexts other than system that this agent can run (ContextRestricted, ContextCurrentUser). Empty: system
	// only, and a job asking for anything else is refused with ErrContextUnsupported. Set before the Verifier is shared.
	Contexts []string

	mu sync.RWMutex
}

// SetContexts replaces Contexts while the Verifier is shared (lane B2: the agent refreshes it with every check-in's capability list, so the
// verifier accepts exactly the contexts the server was told about).
func (v *Verifier) SetContexts(c []string) {
	v.mu.Lock()
	v.Contexts = append([]string(nil), c...)
	v.mu.Unlock()
}

// SetKey replaces the pinned signing key (nil = none).
func (v *Verifier) SetKey(pub ed25519.PublicKey) { v.mu.Lock(); v.PublicKey = pub; v.mu.Unlock() }

// SetDevice replaces the device id jobs must be bound to.
func (v *Verifier) SetDevice(id string) { v.mu.Lock(); v.DeviceID = id; v.mu.Unlock() }

// Key is the pinned signing key.
func (v *Verifier) Key() ed25519.PublicKey { v.mu.RLock(); defer v.mu.RUnlock(); return v.PublicKey }

// Device is the device id jobs and checks must be bound to.
func (v *Verifier) Device() string { v.mu.RLock(); defer v.mu.RUnlock(); return v.DeviceID }

func (v *Verifier) snapshot() (ed25519.PublicKey, string) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.PublicKey, v.DeviceID
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// VerifyObject checks an ed25519 signature over the canonical form of raw
// (minus its "signature" member). It applies no job policy, so it also
// serves signed check definitions.
func (v *Verifier) VerifyObject(raw []byte, sigB64 string) error {
	pub, _ := v.snapshot()
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: no pinned signing key", ErrBadSignature)
	}
	if len(raw) == 0 || sigB64 == "" {
		return fmt.Errorf("%w: missing signature", ErrBadSignature)
	}
	sig, err := decodeB64(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: undecodable signature", ErrBadSignature)
	}
	canon, err := Canonical(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJob, err)
	}
	if !ed25519.Verify(pub, canon, sig) {
		return ErrBadSignature
	}
	return nil
}

// VerifyDomain checks a signature over domain + "\n" + the canonical form of raw (minus
// its "signature" member). The domain line separates a change-monitoring
// configuration from a job or a check: neither can ever verify as the other.
func (v *Verifier) VerifyDomain(domain string, raw []byte, sigB64 string) error {
	pub, _ := v.snapshot()
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: no pinned signing key", ErrBadSignature)
	}
	if len(raw) == 0 || sigB64 == "" {
		return fmt.Errorf("%w: missing signature", ErrBadSignature)
	}
	sig, err := decodeB64(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: undecodable signature", ErrBadSignature)
	}
	canon, err := Canonical(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJob, err)
	}
	if !ed25519.Verify(pub, append([]byte(domain+"\n"), canon...), sig) {
		return ErrBadSignature
	}
	return nil
}

// Verify order: key sanity, signature over canonical JSON, then expiry,
// device scope, type and bounds. All must pass.
func (v *Verifier) Verify(j api.Job) error {
	pub, dev := v.snapshot()
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: no pinned signing key", ErrBadSignature)
	}
	if len(j.Raw) == 0 || j.Signature == "" {
		return fmt.Errorf("%w: missing signature", ErrBadSignature)
	}
	sig, err := decodeB64(j.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: undecodable signature", ErrBadSignature)
	}
	canon, err := Canonical(j.Raw)
	if err != nil {
		return fmt.Errorf("%w (%w): %v", ErrInvalidJob, errUnauthenticated, err)
	}
	if !ed25519.Verify(pub, canon, sig) {
		return ErrBadSignature
	}
	// ---- signature OK; everything below is policy on authentic data ----
	if j.DecodeErr != nil {
		// authentic, but not a job object this agent understands exactly (an unknown member, another spelling, a wrong type): refused, never
		// run with part of what was signed ignored
		return fmt.Errorf("%w: %v", ErrInvalidJob, j.DecodeErr)
	}
	if j.JobID == "" || j.Attempt < 0 {
		return fmt.Errorf("%w: job_id/attempt", ErrInvalidJob)
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	if !j.ExpiresAt.OK {
		return fmt.Errorf("%w: missing expires_at", ErrInvalidJob)
	}
	if !now.Before(j.ExpiresAt.T) {
		return ErrExpired
	}
	if j.IssuedAt.OK && j.IssuedAt.T.After(now.Add(futureSkew)) {
		return fmt.Errorf("%w: issued_at in the future", ErrInvalidJob)
	}
	switch {
	case j.Type == TypePowerShell || j.Type == TypeShell || j.Type == TypePython:
		if j.Script == "" || len(j.Script) > MaxScriptBytes {
			return fmt.Errorf("%w: script size", ErrInvalidJob)
		}
	case j.Type == TypeReboot || j.Type == TypeCollect:
	case IsHandlerType(j.Type):
		// remote tools, patch and software jobs carry no script; their params are validated by the handler (and signed with the job). The list
		// comes from the type tables, the same ones process() dispatches on: a hand-kept list here once missed patch_configure.
		if j.Script != "" {
			return fmt.Errorf("%w: a remote tool job carries no script", ErrInvalidJob)
		}
	default:
		return fmt.Errorf("%w: unknown type %q", ErrInvalidJob, j.Type)
	}
	if len(j.Params) > MaxParamsBytes {
		return fmt.Errorf("%w: params too large", ErrInvalidJob)
	}
	// Last, so that every other policy check has run on a vector or job first (review CR11). A job must name this device (CORE-DS-76): the server always signs device_id, so an unbound job, or an agent that does not know its own id, is
	// not something to run.
	if j.DeviceID == "" || dev == "" || string(j.DeviceID) != dev {
		return ErrWrongDevice
	}
	// The execution context comes after the device check: only a job that is otherwise runnable on this device is refused for its context.
	return v.checkContext(j)
}

// checkContext refuses a job whose execution context this agent cannot run. A job is never downgraded to the system context.
func (v *Verifier) checkContext(j api.Job) error {
	c := j.ExecutionContext
	if c == "" || c == ContextSystem {
		if j.UserSession != nil {
			return fmt.Errorf("%w: user_session on a system job", ErrInvalidJob)
		}
		return nil
	}
	v.mu.RLock()
	contexts := v.Contexts
	v.mu.RUnlock()
	for _, ok := range contexts {
		if c == ok && ok != ContextSystem {
			if j.UserSession != nil && c != ContextCurrentUser {
				return fmt.Errorf("%w: user_session on a %s job", ErrInvalidJob, c)
			}
			return contextJobType(j) // the one rule, shared with the executor: only a script runs in a non-system context
		}
	}
	if len(c) > 40 {
		c = c[:40]
	}
	return fmt.Errorf("%w: %q", ErrContextUnsupported, c)
}

// Limits returns clamped timeout and output cap for a verified job.
func Limits(j api.Job) (time.Duration, int) {
	t := j.TimeoutS
	if t == 0 {
		t = DefaultTimeoutS
	}
	if t < MinTimeoutS {
		t = MinTimeoutS
	}
	if t > MaxTimeoutS {
		t = MaxTimeoutS
	}
	m := j.MaxOutputBytes
	if m <= 0 {
		m = DefaultMaxOutputBytes
	}
	if m > HardMaxOutputBytes {
		m = HardMaxOutputBytes
	}
	return time.Duration(t) * time.Second, m
}

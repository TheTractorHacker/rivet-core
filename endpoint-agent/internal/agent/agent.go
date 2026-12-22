// Package agent is the orchestration layer: enrollment, the sample/check-in
// loop, job polling, updates and the revoked/dormant state machine. All OS
// access is behind collect.Platform, jobs.Rebooter and the injected clock, so
// the whole loop is exercised on Linux in tests.
package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/buffer"
	"rivetit-agent/internal/change"
	"rivetit-agent/internal/clamav"
	"rivetit-agent/internal/collect"
	"rivetit-agent/internal/deploy"
	"rivetit-agent/internal/hypervisor"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/logs"
	"rivetit-agent/internal/mesh"
	"rivetit-agent/internal/patch"
	"rivetit-agent/internal/remote"
	"rivetit-agent/internal/secconfig"
	"rivetit-agent/internal/store"
	"rivetit-agent/internal/update"
)

// ErrRestartRequested is returned by Run when the process must exit so the
// supervisor (SCM recovery action / systemd) starts a different binary.
var ErrRestartRequested = errors.New("restart requested (update applied or rolled back)")

// ExitRestart is the process exit code used for ErrRestartRequested.
const ExitRestart = 75

const (
	defaultCheckIn     = 300 * time.Second
	defaultCollect     = 60 * time.Second
	minInterval        = 10 * time.Second
	maxInterval        = time.Hour
	lowRateInterval    = 300 * time.Second // pending_approval / ambiguous
	inventoryEvery     = 15 * time.Minute
	inventoryMaxAge    = 24 * time.Hour
	meshMaxAge         = 24 * time.Hour
	dormantPoll        = 60 * time.Second
	maxBuffered        = 100
	safetyJobPollEvery = 10
	revokedMessage     = "device credential REVOKED by the server: the agent is dormant, job execution stopped and the credential was wiped; re-enroll with a new enrollment token to resume"
)

// Options configure an Agent.
type Options struct {
	Store    *store.Store
	Version  string
	Exe      string // installed binary path; "" disables self-update
	Platform collect.Platform
	Rebooter jobs.Rebooter
	Log      *slog.Logger
	Now      func() time.Time
	// Test hooks
	MinInterval time.Duration // lower clamp for intervals (default 10s)
	// PendingInterval overrides the low re-check rate used while the device is
	// pending_approval/ambiguous (default 300s); for tests and e2e runs.
	PendingInterval time.Duration
	WaitFn          func(ctx context.Context, d time.Duration) bool
	Updater         *update.Manager
	// Rand returns a value in [0,1) for interval jitter and the module_disabled
	// back-off. nil = math/rand/v2; tests pin it for deterministic delays.
	Rand func() float64
	// Mesh reads the MeshCentral agent state and node id (nil = the real
	// machine: the saved install outcome plus the platform's usual locations).
	Mesh *mesh.Reporter
	// MeshJobs holds the test hooks of the mesh_install / mesh_uninstall jobs (zero value = the real thing).
	MeshJobs mesh.JobDeps
}

// Agent is the endpoint agent runtime.
type Agent struct {
	o   Options
	log *slog.Logger

	mu           sync.Mutex
	cfg          store.Config
	client       *api.Client
	col          *collect.Collector
	runner       *collect.CheckRunner
	ring         *buffer.Ring
	exec         *jobs.Executor
	verifier     *jobs.Verifier
	upd          *update.Manager
	meshRep      *mesh.Reporter
	logs         *logs.Manager        // RMM Phase 8 log collection; idle until a check-in offers logs:collect
	hv           *hypervisor.Manager  // Proxmox / Hyper-V visibility; idle until a check-in offers "hypervisor" with a signed configuration
	chg          *change.Manager      // change monitoring; idle until a check-in offers change:monitor with a signed configuration
	contexts     *contextSet          // the non-system execution contexts this build runs (EXEC-B1-3, contexts.go)
	trustPin     atomic.Value         // trustPrint of the trust settings this process adopted or wrote (EXEC-A1-4, trust.go)
	trustWarned  atomic.Value         // the last differing trustPrint that was logged
	signedSeen   atomic.Int32         // highest signed_config version announced since start
	checksSigned atomic.Bool          // this server has delivered a check list that was entirely signed (CORE-AGENT-4, see checkSigningRequired)
	updTransient map[string]int       // temporary self-update failures per version (drives the back-off)
	updSelfTest  map[string]int       // selftest timeouts per version (the only failures that can make a version permanent)
	updRetryAt   map[string]time.Time // earliest next self-update attempt per version after a temporary failure (review R3-4)
	skew         time.Duration        // the correction being applied (zero while the PC clock is close enough)
	clkOff       time.Duration        // estimate of server time minus the PC clock
	clkHave      bool
	clkWarned    time.Time // last time the clock warning was logged (once per hour)
	timeRetrySeq uint64    // the seq a time refusal was already retried for
	// The server-time floor for security decisions (CORE-AGENT-3): the latest server time ever observed (floorSrv) and the raw PC/monotonic reading
	// when it was (floorAt). It only moves forward, so a response cannot wind the job-expiry clock back (see securityNow, clock.go).
	floorSrv    time.Time
	floorAt     time.Time
	floorSaved  time.Time // the floor last written to state.json
	floorWarned time.Time // last "server time went backwards" warning (once per hour)

	tokCache struct {
		mtime time.Time
		size  int64
		val   string
	}
	loggedDormant bool
	loggedNoToken bool
	// module_disabled bookkeeping (server answered 503 module_disabled)
	disabledN      int       // consecutive disabled answers (drives the back-off growth)
	disabledLogged time.Time // last time the disabled state was logged (once per hour)
	invAt          time.Time
	invPending     *api.Inventory
	sw             swState
	checkins       int
	restart        bool
	runCtx         context.Context

	inst   *instant   // instant job delivery: the waiting connection (instant.go)
	jobsMu sync.Mutex // one job poll at a time, and none while a self-update is being applied (the restart would kill a job that just started)
}

// New builds an Agent (no I/O besides loading config).
func New(o Options) (*Agent, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MinInterval == 0 {
		o.MinInterval = minInterval
	}
	if o.PendingInterval == 0 {
		o.PendingInterval = lowRateInterval
	}
	cfg, err := o.Store.LoadConfig()
	if err != nil {
		return nil, err
	}
	a := &Agent{o: o, log: o.Log, cfg: cfg, meshRep: o.Mesh}
	if o.Log != nil {
		mesh.OnUntrusted = func(path, reason string) {
			o.Log.Error("refusing to run the Mesh agent executable (mesh_agent_path or the default location): it is not in a trusted location or not owned and protected by SYSTEM/Administrators; Mesh features are disabled until that is fixed", "path", path, "reason", reason)
		}
	}
	if st0, err := o.Store.LoadState(); err == nil {
		a.loadClock(st0)
		a.loadFloor(st0)
	}
	if a.meshRep == nil {
		a.meshRep = &mesh.Reporter{StateDir: o.Store.Dir, Probe: mesh.Probe{GOOS: runtime.GOOS, ExtraPaths: []string{cfg.MeshAgentPath}}, Now: a.now, Override: a.meshNodeOverride}
	}
	a.col = collect.New(o.Platform, func() store.Config { a.mu.Lock(); defer a.mu.Unlock(); return a.cfg })
	a.col.SetStateDir(o.Store.Dir)
	a.col.VerifyCheck = func(c store.CheckSpec) error {
		if len(c.Raw) == 0 {
			return errors.New("unsigned")
		}
		a.mu.Lock()
		v := &jobs.Verifier{PublicKey: a.verifier.Key()}
		a.mu.Unlock()
		if err := v.VerifyObject(c.Raw, c.Signature); err != nil {
			return err
		}
		return checkBoundToDevice(c.Raw, a.verifier.Device())
	}
	a.col.RequireSigned = a.checkSigningRequired
	a.runner = collect.NewCheckRunner(a.col)
	a.ring = buffer.Open(o.Store.BufferPath(), cfg.BufferMaxSamples, cfg.BufferMaxBytes)
	a.verifier = &jobs.Verifier{Now: a.securityNow} // expiry is a security decision: never earlier than the server-time floor (CORE-AGENT-3)
	a.setupContexts(cfg)                            // the execution contexts besides system this build runs (EXEC-B1-3, EXEC-B2-3)
	a.logs = logs.New(logs.Options{
		Offset:    func() time.Duration { a.mu.Lock(); defer a.mu.Unlock(); return a.skew },
		Readers:   logs.PlatformReaders(remote.ExecRunner{}),
		Send:      a.sendLogs,
		StatePath: o.Store.LogsStatePath(),
		Now:       a.now,
		Redact:    func(s string) string { return jobs.Redact(s, a.token()) },
		Log:       a.log,
		OnRevoked: func(err error) { a.goDormant(revokedMessage + " (" + err.Error() + ")") },
	})
	a.chg = change.New(change.Options{
		Registry:  change.SystemRegistry(),
		Runner:    remote.ExecRunner{},
		Send:      a.sendChanges,
		StatePath: o.Store.ChangeStatePath(),
		Now:       a.now,
		Redact:    func(s string) string { return jobs.Redact(s, a.token()) },
		Log:       a.log,
		OnRevoked: func(err error) { a.goDormant(revokedMessage + " (" + err.Error() + ")") },
		GOOS:      change.Platform(),
		ExtraRoots: func() []string {
			a.mu.Lock()
			defer a.mu.Unlock()
			return a.cfg.ChangeExtraRoots
		},
		MapPath:  change.MapPath,
		TaskRoot: change.TaskRoot(),
		Verify: func(domain string, raw []byte, sig string) error {
			a.mu.Lock()
			v := &jobs.Verifier{PublicKey: a.verifier.Key()}
			a.mu.Unlock()
			return v.VerifyDomain(domain, raw, sig)
		},
	})
	a.inst = newInstant()
	a.hv = hypervisor.New(hypervisor.ManagerOptions{
		Detect:  hypervisor.SystemDetector(remote.ExecRunner{}),
		GOOS:    hypervisor.GOOS(),
		Now:     a.now,
		Log:     a.log,
		SeqPath: o.Store.HypervisorSeqPath(),
		Verify: func(domain string, raw []byte, sig string) error {
			a.mu.Lock()
			v := &jobs.Verifier{PublicKey: a.verifier.Key()}
			a.mu.Unlock()
			return v.VerifyDomain(domain, raw, sig)
		},
	})
	if o.Updater != nil {
		a.upd = o.Updater
	} else if o.Exe != "" {
		a.upd = &update.Manager{Paths: update.PathsFor(o.Exe), Version: o.Version, StatePath: o.Store.UpdatePath(), Now: o.Now, ReleaseTrust: a.releaseTrust}
	}
	return a, nil
}

// now is the skew-corrected clock (server time as best known).
func (a *Agent) now() time.Time {
	a.mu.Lock()
	s := a.skew
	a.mu.Unlock()
	return a.o.Now().Add(s)
}

func (a *Agent) stamp() string { return a.now().UTC().Format(time.RFC3339) }

// token returns the device token, re-reading the file only when it changed.
func (a *Agent) token() string {
	fi, err := os.Stat(a.o.Store.TokenPath())
	if err != nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tokCache.val != "" && fi.ModTime().Equal(a.tokCache.mtime) && fi.Size() == a.tokCache.size {
		return a.tokCache.val
	}
	v, err := a.o.Store.LoadToken()
	if err != nil {
		a.log.Error("cannot read device token", "err", err)
		return ""
	}
	a.tokCache.mtime, a.tokCache.size, a.tokCache.val = fi.ModTime(), fi.Size(), v
	return v
}

func (a *Agent) invalidateToken() {
	a.mu.Lock()
	a.tokCache.val = ""
	a.mu.Unlock()
}

// buildClient (re)creates the HTTP client from the current config.
func (a *Agent) buildClient() error {
	cfg, err := a.o.Store.LoadConfig()
	if err != nil {
		return err
	}
	if cfg.ServerURL == "" {
		return errors.New("no server_url configured")
	}
	c, err := api.New(api.Options{ServerURL: cfg.ServerURL, CAFile: cfg.CAFile, PinSPKISHA256: cfg.PinSPKISHA256,
		Token: a.token, UserAgent: "rivetit-agent/" + a.o.Version, Now: a.now})
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.cfg, a.client = cfg, c
	a.mu.Unlock()
	return nil
}

func (a *Agent) api() *api.Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.client
}

// liveTransport sends through the CURRENT API client's transport, so hosted installer downloads use the configured ca_file and the SPKI pin (for the
// server host) and follow a configuration change without rebuilding the executor (CORE-DS-51).
type liveTransport struct{ a *Agent }

func (t liveTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c := t.a.api()
	if c == nil {
		return nil, errors.New("no server configured")
	}
	return c.HTTPClient().Transport.RoundTrip(r)
}

// downloadClient is the http.Client of software deployment downloads: the API client's TLS trust, no overall timeout (the engine bounds the transfer).
func (a *Agent) downloadClient() *http.Client { return &http.Client{Transport: liveTransport{a}} }

// ReportJob implements jobs.Reporter.
func (a *Agent) ReportJob(ctx context.Context, r api.JobReport) error {
	return a.api().ReportJob(ctx, r)
}

func (a *Agent) syncVerifier(st store.State) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st.SigningPublicKey != "" {
		if b, err := base64.StdEncoding.DecodeString(st.SigningPublicKey); err == nil && len(b) == ed25519.PublicKeySize {
			a.verifier.SetKey(ed25519.PublicKey(b))
		} else {
			a.verifier.SetKey(nil)
		}
	} else {
		a.verifier.SetKey(nil)
	}
	a.verifier.SetDevice(st.DeviceID)
	a.pinTrust(st) // EXEC-A1-4: this is the trust this process uses until it adopts a state again
}

func (a *Agent) newExecutor(ctx context.Context) {
	a.mu.Lock()
	cfg := a.cfg
	a.mu.Unlock()
	e := &jobs.Executor{
		Store: jobs.OpenStore(a.o.Store.JobsPath()), Verifier: a.verifier, Reporter: a,
		Rebooter: a.o.Rebooter, Concurrency: cfg.MaxConcurrentJobs, Now: a.now, Log: a.log,
		Disabled: cfg.DisableJobs,
		Secrets: func() []string {
			s := []string{a.token()}
			if et, _ := a.o.Store.LoadEnrollToken(); et != "" {
				s = append(s, et)
			}
			return s
		},
		Collect: func(ctx context.Context) (string, error) {
			b, err := json.Marshal(a.col.Inventory(ctx))
			return string(b), err
		},
	}
	e.Remote = remote.Deps{StateDir: a.o.Store.Dir, T: agentTransport{a}, Volumes: a.scanVolumes}.Handlers()
	// The pushed MeshCentral agent install and removal (mesh_install, mesh_uninstall). Both run through the same
	// pinned-download-and-install routine as the installer and refresh the Mesh state the next check-in reports.
	md := a.o.MeshJobs
	md.StateDir, md.Log = a.o.Store.Dir, a.log
	if md.Probe == nil {
		md.Probe = func() mesh.Probe { return a.meshRep.Probe }
	}
	md.OnChange = func() { a.meshRep.Invalidate() }
	for typ, h := range md.Handlers() {
		e.Remote[typ] = h
	}
	e.DisableRemote = cfg.DisableRemote
	// ClamAV (clamav_status, clamav_scan, clamav_quarantine): withdrawn with the remote tools (disable_remote).
	for typ, h := range (clamav.Engine{StateDir: a.o.Store.Dir}).Handlers() {
		e.Remote[typ] = h
	}
	// Security configuration (sec_config_apply, sec_config_hash): the agent half of a configuration deployment; withdrawn with the remote tools too.
	for typ, h := range (secconfig.Engine{StateDir: a.o.Store.Dir}).Handlers() {
		e.Remote[typ] = h
	}
	// Patch management (patch_scan, patch_install): withdrawn by config.disable_patching only.
	for typ, h := range (patch.Engine{}).Handlers() {
		e.Remote[typ] = h
	}
	e.DisablePatching = cfg.DisablePatching
	// Software deployment (software_detect, software_install): withdrawn by config.disable_software only.
	for typ, h := range (deploy.Engine{StateDir: a.o.Store.Dir, HTTP: a.downloadClient()}).Handlers() {
		e.Remote[typ] = h
	}
	e.DisableSoftware = cfg.DisableSoftware
	e.OnRevoked = func(err error) { a.goDormant(revokedMessage + " (" + err.Error() + ")") }
	e.OnDone = a.inst.jobDone
	// The non-system execution contexts (EXEC-B1-3, EXEC-B2-3): the runner of every context this build offers, and the Verifier's accepted
	// contexts as the next check-in will announce them (a job can arrive before the first check-in of this process).
	e.Contexts = a.contextRunners()
	a.execCapabilities()
	e.Recover()
	e.Start(ctx)
	a.mu.Lock()
	a.exec = e
	a.mu.Unlock()
}

func (a *Agent) executor() *jobs.Executor {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.exec
}

// goDormant is the revoked state: stop jobs, wipe the credential, persist,
// and stop talking to the server until a human re-enrolls.
func (a *Agent) goDormant(reason string) {
	if e := a.executor(); e != nil {
		e.Halt()
	}
	a.logs.Configure(nil) // a revoked device ships nothing
	_ = a.chg.Configure(nil)
	_ = a.hv.Configure(nil)
	a.inst.set("", 0)
	if err := a.o.Store.WipeToken(); err != nil {
		a.log.Error("could not wipe device token", "err", err)
	}
	a.invalidateToken()
	a.o.Store.ClearInflight()
	_ = a.ring.RemoveThrough(^uint64(0))
	_ = a.o.Store.Update(func(st *store.State) error {
		st.Dormant, st.DormantReason, st.Status = true, reason, store.StatusDormant
		return nil
	})
	a.syncVerifier(store.State{})
	a.log.Error(reason)
}

// ---- enrollment ----

// Enroll exchanges an enrollment token for a device credential. Re-running it
// with the same install_id rotates the credential and keeps the identity.
func (a *Agent) Enroll(ctx context.Context, token string) (*api.EnrollResponse, error) {
	if err := a.buildClient(); err != nil {
		return nil, err
	}
	id, err := a.o.Store.InstallID()
	if err != nil {
		return nil, err
	}
	dev := a.col.Device(ctx, id, a.o.Version)
	resp, err := a.api().Enroll(ctx, api.EnrollRequest{EnrollmentToken: token, Device: dev})
	if err != nil {
		return nil, err
	}
	if err := a.o.Store.SaveToken(resp.DeviceToken); err != nil {
		return nil, fmt.Errorf("store device token: %w", err)
	}
	a.invalidateToken()
	if _, err := base64.StdEncoding.DecodeString(resp.SigningPublicKey); err != nil || resp.SigningPublicKey == "" {
		a.log.Warn("enrollment returned no usable signing_public_key: jobs and updates will be refused")
		resp.SigningPublicKey = ""
	}
	status := resp.Status
	if status == "" {
		status = store.StatusLinked
	}
	err = a.o.Store.Update(func(st *store.State) error {
		st.DeviceID, st.Status, st.MatchedAssetID = resp.DeviceID.String(), status, resp.MatchedAssetID
		st.SigningKeyID = resp.SigningKeyID
		st.SigningPublicKey = resp.SigningPublicKey
		st.CheckInIntervalS = resp.CheckInIntervalS
		st.CollectIntervalS = resp.Config.CollectIntervalS
		st.Checks = toStoreChecks(resp.Config.Checks)
		st.Dormant, st.DormantReason, st.LastError = false, "", ""
		st.EnrolledAt = a.o.Now().UTC()
		st.ServerFeatures, st.SoftwareHash = nil, "" // unknown until the new server says so
		st.LogsConfigSeq, st.SignedConfigV = 0, 0    // per-server signing memory: a new enrolment may be a different server (review R3-3)
		st.ServerTimeFloor = ""                      // and its clock (CORE-AGENT-3): the new server's answers set a new floor
		st.ChecksSignedSeen = false                  // and whether it signs its checks (CORE-AGENT-4)
		if resp.Config.SignedConfig > 0 {
			st.SignedConfigV = resp.Config.SignedConfig // persisted with the rest of the enrolment state (review R4-2)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	a.signedSeen.Store(int32(resp.Config.SignedConfig))
	a.checksSigned.Store(false)
	a.resetFloor()
	a.observeResponse(resp.ServerTime, a.o.Now())
	st, _ := a.o.Store.LoadState()
	a.syncVerifier(st)
	a.noteSignedChecks(st.Checks)
	a.o.Store.DropEnrollToken()
	a.log.Info("enrolled", "device_id", resp.DeviceID.String(), "status", status)
	return resp, nil
}

func toStoreChecks(in []api.CheckSpec) []store.CheckSpec {
	out := make([]store.CheckSpec, 0, len(in))
	for _, c := range in {
		out = append(out, store.CheckSpec{Key: c.Key, Type: c.Type, Params: c.Params, IntervalS: c.IntervalS, Signature: c.Signature, OS: c.OS, Raw: c.Raw})
	}
	return out
}

// ---- sampling ----

func (a *Agent) sample(ctx context.Context) {
	st, _ := a.o.Store.LoadState()
	m := a.col.Metrics(ctx)
	checks := a.runner.Run(ctx, applyPolicyToChecks(st.Checks, st.PolicyFeatures), a.now())
	checks = append(checks, updateCheck(st, a.o.Version))
	if _, err := a.ring.Append(a.stamp(), &m, checks); err != nil {
		a.log.Warn("could not persist sample", "err", err)
	}
}

// cloneFeatures copies a feature map (nil stays nil).
func cloneFeatures(in map[string]bool) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// applyPolicyToChecks enforces the policy's check toggles locally, as a second
// line behind the server (which already leaves such checks out of the list):
// "checks": false runs none, "script_checks": false skips the checks that run a
// script. An absent toggle means allowed.
func applyPolicyToChecks(specs []store.CheckSpec, features map[string]bool) []store.CheckSpec {
	specs = checksForOS(specs, runtime.GOOS)
	if len(features) == 0 {
		return specs
	}
	if v, ok := features["checks"]; ok && !v {
		return nil
	}
	if v, ok := features["script_checks"]; ok && !v {
		out := make([]store.CheckSpec, 0, len(specs))
		for _, c := range specs {
			if c.Type != "script" {
				out = append(out, c)
			}
		}
		return out
	}
	return specs
}

// checksForOS drops every check limited to another operating system (the
// optional "os" member, rc.24). The server already leaves such checks out of
// the list it sends; this is the second line, so a wrong or old server list can
// never make Windows look for a Linux service. An empty or "any" target, and
// any value this agent does not know, runs everywhere (old behaviour).
func checksForOS(specs []store.CheckSpec, goos string) []store.CheckSpec {
	keep := true
	for _, c := range specs {
		if (c.OS == "windows" || c.OS == "linux") && c.OS != goos {
			keep = false
			break
		}
	}
	if keep {
		return specs
	}
	out := make([]store.CheckSpec, 0, len(specs))
	for _, c := range specs {
		if (c.OS == "windows" || c.OS == "linux") && c.OS != goos {
			continue
		}
		out = append(out, c)
	}
	return out
}

func updateCheck(st store.State, version string) api.CheckResult {
	if f := st.UpdateFailure; f != nil {
		d := fmt.Sprintf("update to %s failed: %s", f.Version, f.Reason)
		if len(d) > 300 {
			d = d[:300]
		}
		return api.CheckResult{Key: "agent_update", Status: collect.Fail, Detail: d}
	}
	return api.CheckResult{Key: "agent_update", Status: collect.OK, Detail: "agent " + version}
}

// ---- check-in ----

type checkinOutcome struct {
	delay    time.Duration
	ok       bool
	disabled bool // the server is switched off (503 module_disabled): not an error, do not grow the failure counter
}

// Capabilities is what this agent reports in every check-in so a server can
// choose job types and update binaries: "job:<type>" for each runnable job
// type and "check:<type>" for each check type, sorted.
func Capabilities() []string {
	var out []string
	for _, t := range jobs.JobTypes() {
		out = append(out, "job:"+t)
	}
	for _, t := range collect.CheckTypes {
		out = append(out, "check:"+t)
	}
	if collect.SoftwareSupported() {
		out = append(out, featureSoftware)
	}
	out = append(out, featurePolicies) // this agent applies the effective policy of config.policy
	// RMM Phase 6 and 8: the remote tools (services, processes, files) and log collection. The server only queues a remote
	// tool for, and only offers log collection to, an agent that announced the flag.
	out = append(out, remote.CapServices, remote.CapProcesses, remote.CapFiles, remote.CapStorage)
	if jobs.SupportsType(jobs.TypePatchScan) {
		out = append(out, patch.CapScan, patch.CapInstall) // RMM Phase 4: scan for and install updates (never reboots)
	}
	if jobs.SupportsType(jobs.TypePatchConfigure) {
		out = append(out, patch.CapConfigure) // Windows Update control: sets/restores only the policy values it owns, reports externally_managed instead of fighting a GPO/WSUS/MDM
	}
	if jobs.SupportsType(jobs.TypeClamavScan) {
		out = append(out, clamav.CapStatus, clamav.CapScan, clamav.CapQuarantine, clamav.CapSHA256, clamav.CapVerified) // Security: detect ClamAV, scan on demand, quarantine on request (not real-time protection)
	}
	if jobs.SupportsType(jobs.TypeSecConfigApply) {
		out = append(out, secconfig.CapApply, secconfig.CapHash) // Security: apply a signed configuration revision to the allowlisted ClamAV files, report the effective hash
	}
	if jobs.SupportsType(jobs.TypeSecConfigApply) && runtime.GOOS == "linux" {
		out = append(out, secconfig.CapPreserve) // the apply job accepts `preserve` (keeps the daemon's privilege drop); Linux only
	}
	if jobs.SupportsType(jobs.TypeSoftwareDetect) {
		out = append(out, deploy.CapDetect, deploy.CapInstall) // RMM Phase 5: detect and install software (never reboots)
	}
	out = append(out, api.CapMeshNodeID) // can read and report the local MeshCentral node id (a no-op without a Mesh agent)
	if logs.Supported() {
		out = append(out, api.FeatureLogs, api.FeatureLogPresets) // security presets: the empty level list and the aggregated sources
	}
	if change.Supported() {
		out = append(out, api.FeatureChange) // registry, file, group and scheduled-task change monitoring
	}
	if hypervisor.Supported() {
		out = append(out, api.FeatureHypervisor) // Proxmox VE / Hyper-V visibility (off until the server's signed configuration enables it)
	}
	out = append(out, api.FeatureInstant) // can hold one waiting connection that says "check for jobs now"
	sort.Strings(out)
	return out
}

// capabilities is Capabilities() minus what the local configuration switches off (disable_remote, disable_patching, disable_logs): an
// agent that cannot do a thing must not announce it.
func (a *Agent) capabilities() []string {
	a.mu.Lock()
	cfg := a.cfg
	a.mu.Unlock()
	// exec:<context> only while that context can run here, and from now on exactly what the job Verifier accepts (EXEC-B1-3, EXEC-B2-3)
	caps := append(Capabilities(), a.execCapabilities()...)
	sort.Strings(caps)
	if !cfg.DisableRemote && !cfg.DisableLogs && !cfg.DisablePatching && !cfg.DisableSoftware && !cfg.DisableChange && !cfg.DisableHypervisor && !cfg.DisableInstant && !cfg.DisableJobs {
		return caps
	}
	out := caps[:0:0]
	for _, c := range caps {
		switch {
		case cfg.DisableRemote && (c == api.CapMeshNodeID || c == remote.CapServices || c == remote.CapProcesses || c == remote.CapFiles || c == remote.CapStorage || c == clamav.CapStatus || c == clamav.CapScan || c == clamav.CapQuarantine || c == clamav.CapSHA256 || c == clamav.CapVerified || c == secconfig.CapApply || c == secconfig.CapHash || c == secconfig.CapPreserve || (strings.HasPrefix(c, "job:") && (jobs.IsRemoteType(strings.TrimPrefix(c, "job:")) || jobs.IsClamavType(strings.TrimPrefix(c, "job:")) || jobs.IsSecConfigType(strings.TrimPrefix(c, "job:"))))):
			continue
		case cfg.DisablePatching && (c == patch.CapScan || c == patch.CapInstall || c == patch.CapConfigure || (strings.HasPrefix(c, "job:") && jobs.IsPatchType(strings.TrimPrefix(c, "job:")))):
			continue
		case cfg.DisableSoftware && (c == deploy.CapDetect || c == deploy.CapInstall || (strings.HasPrefix(c, "job:") && jobs.IsSoftwareType(strings.TrimPrefix(c, "job:")))):
			continue
		case cfg.DisableLogs && (c == api.FeatureLogs || c == api.FeatureLogPresets):
			continue
		case cfg.DisableChange && c == api.FeatureChange:
			continue
		case cfg.DisableHypervisor && c == api.FeatureHypervisor:
			continue
		case (cfg.DisableInstant || cfg.DisableJobs) && c == api.FeatureInstant:
			continue
		}
		out = append(out, c)
	}
	return out
}

// agentTransport lets the file tools use whatever API client the agent holds now (it is rebuilt when the configuration changes).
type agentTransport struct{ a *Agent }

func (t agentTransport) Transfer(ctx context.Context, tr api.TransferRequest) (*api.TransferResponse, error) {
	c := t.a.api()
	if c == nil {
		return nil, errors.New("no api client")
	}
	return c.Transfer(ctx, tr)
}

// sendChanges ships one agent_changes body for the change monitor.
func (a *Agent) sendChanges(ctx context.Context, body []byte) (*api.ChangeAck, error) {
	c := a.api()
	if c == nil {
		return nil, errors.New("no api client")
	}
	return c.SendChanges(ctx, body)
}

// sendLogs ships one agent_logs body for the log manager.
func (a *Agent) sendLogs(ctx context.Context, body []byte) (*api.LogAck, error) {
	c := a.api()
	if c == nil {
		return nil, errors.New("no api client")
	}
	return c.SendLogs(ctx, body)
}

func (a *Agent) rand() float64 {
	if a.o.Rand != nil {
		return a.o.Rand()
	}
	return rand.Float64()
}

// intervalJitter is the +/-10 % spread applied to the check-in interval so a fleet
// that started together (or recovered from an outage together) drifts apart.
const intervalJitter = 0.1

// moduleDisabled handles the 503 module_disabled answer: the credential, the
// in-flight request and the ring buffer all stay; the agent keeps sampling
// locally (the buffer caps at maxBuffered), polls no jobs and checks no
// updates (both only happen after a successful check-in), and waits
// DisabledBackoff. The state is logged at most once per hour.
func (a *Agent) moduleDisabled(ae *api.APIError) checkinOutcome {
	a.inst.set("", 0)
	d := api.DisabledBackoff(a.disabledN, ae.RetryAfterRaw, a.rand)
	a.disabledN++
	if now := a.o.Now(); a.disabledLogged.IsZero() || now.Sub(a.disabledLogged) >= time.Hour {
		a.disabledLogged = now
		a.log.Warn("server answered module_disabled: the RMM module is switched off there; keeping the credential and buffered data, will retry",
			"code", ae.Code, "next_attempt_in", d.Round(time.Second))
	}
	return checkinOutcome{delay: d, disabled: true}
}

func clampDur(s int, def, lo time.Duration) time.Duration {
	d := time.Duration(s) * time.Second
	if s <= 0 {
		d = def
	}
	if d < lo {
		d = lo
	}
	if d > maxInterval {
		d = maxInterval
	}
	return d
}

// buildInflight allocates the next seq and persists the exact request.
func (a *Agent) buildInflight(ctx context.Context) (*store.Inflight, error) {
	entries := a.ring.Snapshot()
	if len(entries) == 0 {
		a.sample(ctx)
		entries = a.ring.Snapshot()
	}
	req := api.CheckinRequest{AgentVersion: a.o.Version, Buffered: []api.Buffered{}}
	req.Platform, req.Arch, req.Capabilities = runtime.GOOS, runtime.GOARCH, a.capabilities()
	req.ClockOffsetS = a.clockOffsetS()
	var through uint64
	if n := len(entries); n > 0 {
		latest := entries[n-1]
		through = latest.ID
		req.CollectedAt, req.Metrics, req.Checks = latest.CollectedAt, latest.Metrics, latest.Checks
		older := entries[:n-1]
		if len(older) > maxBuffered {
			older = older[len(older)-maxBuffered:]
		}
		for _, e := range older {
			req.Buffered = append(req.Buffered, api.Buffered{CollectedAt: e.CollectedAt, Metrics: e.Metrics, Checks: e.Checks})
		}
	} else {
		req.CollectedAt = a.stamp()
	}
	if req.Checks == nil {
		req.Checks = []api.CheckResult{}
	}
	in := &store.Inflight{ThroughID: through}
	st, _ := a.o.Store.LoadState()
	if ur := st.UpdateResult; ur != nil {
		req.UpdateResult = &api.UpdateResult{Version: ur.Version, State: ur.State, Detail: ur.Detail}
		in.WithUpdate = true
	}
	if inv := a.inventoryIfDue(ctx, st); inv != nil {
		req.Inventory = inv
		in.WithInventory, in.InventoryHash = true, collect.InventoryHash(*inv)
	}
	if mr := a.meshIfDue(ctx, st); mr != nil {
		req.MeshAgent = &api.MeshAgentReport{Installed: mr.Installed, Version: mr.Version, NodeID: mr.NodeID, Error: mr.Error, State: mr.State}
		in.WithMesh, in.MeshHash = true, mr.Hash()
	}
	a.sw.pending = nil
	if rep, plan := a.softwareIfDue(ctx, st); rep != nil {
		req.Software = rep
		in.WithSoftware, in.SoftwareHash, in.SoftwareFull = true, plan.hash, plan.full
		a.sw.pending = plan
		if plan.full {
			a.sw.resync = false
		}
	}
	if hr := a.hv.Build(); hr != nil {
		req.Hypervisor = hr
		in.WithHypervisor = true
	}
	var seq uint64
	if err := a.o.Store.Update(func(s *store.State) error { s.Seq++; seq = s.Seq; return nil }); err != nil {
		return nil, err
	}
	req.Seq = seq
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if in.WithHypervisor && len(body) > hypervisorBodyMax {
		// together with the software list the request would come near the server's 1 MiB cap: this report waits for a smaller check-in
		a.hv.Defer()
		req.Hypervisor, in.WithHypervisor = nil, false
		if body, err = json.Marshal(req); err != nil {
			return nil, err
		}
	}
	// CORE-DS-2: a body the request cap would refuse is never persisted (it would be replayed, and refused, forever). Shed what can wait: the oldest
	// buffered samples first, then the software list, the inventory and the Mesh block, which are re-offered by a later check-in.
	for len(body) > checkinBodyMax {
		switch {
		case len(req.Buffered) > 0:
			drop := max(1, len(req.Buffered)/4)
			req.Buffered = req.Buffered[drop:]
			a.log.Warn("check-in body over the size cap; dropping the oldest buffered samples", "dropped", drop, "bytes", len(body))
		case req.Software != nil:
			req.Software, in.WithSoftware, in.SoftwareHash, in.SoftwareFull = nil, false, "", false
			a.sw.pending, a.sw.collectedAt = nil, time.Time{} // collect and offer it again next time
		case req.Inventory != nil:
			req.Inventory, in.WithInventory, in.InventoryHash = nil, false, ""
		case req.MeshAgent != nil:
			req.MeshAgent, in.WithMesh, in.MeshHash = nil, false, ""
		default:
			return nil, fmt.Errorf("check-in body %d bytes cannot be reduced below the %d byte cap", len(body), checkinBodyMax)
		}
		if body, err = json.Marshal(req); err != nil {
			return nil, err
		}
	}
	in.Seq, in.Body = seq, body
	if err := a.o.Store.SaveInflight(*in); err != nil {
		return nil, err
	}
	return in, nil
}

// meshNodeOverride is the node id an operator set by hand: the config value, else mesh_node_id.txt in the state directory (the same two places the older
// inventory field honours).
func (a *Agent) meshNodeOverride() string {
	a.mu.Lock()
	v := strings.TrimSpace(a.cfg.MeshNodeID)
	a.mu.Unlock()
	if v == "" {
		if b, err := os.ReadFile(filepath.Join(a.o.Store.Dir, "mesh_node_id.txt")); err == nil && len(b) < 1024 {
			v = strings.TrimSpace(string(b))
		}
	}
	return v
}

// meshIfDue returns the MeshCentral agent state when it changed since the last
// acknowledged report or a day has passed; nil on a machine with no Mesh agent
// and nothing to say (the common case: no process is started then).
func (a *Agent) meshIfDue(ctx context.Context, st store.State) *mesh.Report {
	a.mu.Lock()
	off := a.cfg.DisableRemote
	a.mu.Unlock()
	if off || a.meshRep == nil {
		return nil
	}
	r := a.meshRep.Current(ctx)
	if r == nil {
		return nil
	}
	if r.Hash() == st.MeshHash && a.o.Now().Sub(st.MeshSentAt) < meshMaxAge {
		return nil
	}
	return r
}

func (a *Agent) inventoryIfDue(ctx context.Context, st store.State) *api.Inventory {
	now := a.o.Now()
	if a.invPending == nil && !a.invAt.IsZero() && now.Sub(a.invAt) < inventoryEvery {
		return nil
	}
	if a.invPending == nil || now.Sub(a.invAt) >= inventoryEvery {
		inv := a.col.Inventory(ctx)
		a.invAt = now
		h := collect.InventoryHash(inv)
		if h == st.InventoryHash && now.Sub(st.InventorySentAt) < inventoryMaxAge {
			a.invPending = nil
			return nil
		}
		a.invPending = &inv
	}
	return a.invPending
}

// checkIn performs one check-in attempt. attempt is the consecutive failure
// count (for backoff).
func (a *Agent) checkIn(ctx context.Context, attempt int) checkinOutcome {
	bo := api.DefaultBackoff()
	if a.token() == "" {
		return checkinOutcome{delay: a.o.MinInterval}
	}
	in, err := a.o.Store.LoadInflight()
	if in != nil && len(in.Body) > api.MaxRequestBytes {
		// written by an older agent: it can never be sent, so rebuild it from what is buffered now (CORE-DS-2)
		a.log.Warn("dropping a persisted check-in that is over the request cap", "seq", in.Seq, "bytes", len(in.Body))
		a.o.Store.ClearInflight()
		in = nil
	}
	if err != nil || in == nil {
		in, err = a.buildInflight(ctx)
		if err != nil {
			a.log.Error("cannot build check-in", "err", err)
			return checkinOutcome{delay: bo.Delay(attempt)}
		}
	}
	resp, err := a.api().Checkin(ctx, in.Body)
	if err != nil && a.recoverTime(in, err) {
		resp, err = a.api().Checkin(ctx, in.Body) // once, right away, with the corrected stamps
	}
	if err != nil {
		return a.checkinFailed(in, err, attempt, bo)
	}
	return a.checkinSucceeded(ctx, in, resp)
}

func (a *Agent) checkinFailed(in *store.Inflight, err error, attempt int, bo api.Backoff) checkinOutcome {
	_ = a.o.Store.Update(func(st *store.State) error { st.LastError = trunc(err.Error(), 300); return nil })
	var ae *api.APIError
	if errors.Is(err, api.ErrRequestTooLarge) {
		// the same body is refused locally every time: drop it and rebuild a smaller one (CORE-DS-2)
		a.log.Error("check-in body is over the request cap; dropping it", "seq", in.Seq, "err", err)
		a.sw.pending = nil
		a.o.Store.ClearInflight()
		return checkinOutcome{delay: bo.Delay(attempt)}
	}
	if !errors.As(err, &ae) {
		return checkinOutcome{delay: bo.Delay(attempt)}
	}
	switch {
	case ae.ModuleDisabled():
		return a.moduleDisabled(ae)
	case ae.Revoked():
		a.goDormant(revokedMessage)
		return checkinOutcome{delay: dormantPoll}
	case ae.AuthRejected():
		a.log.Error("server rejected the device credential; re-enroll may be required", "code", ae.Code)
		return checkinOutcome{delay: bo.DelayWithRetryAfter(attempt+3, ae.RetryAfter)}
	case ae.Status == 426:
		a.log.Error("server answered 426 tls_required: use the https:// URL (check proxies that terminate TLS); will retry", "code", ae.Code)
		return checkinOutcome{delay: max(bo.DelayWithRetryAfter(attempt+3, ae.RetryAfter), time.Minute)}
	case ae.Status == 409:
		// Duplicate seq: the server already has it. Treat as acknowledged.
		a.log.Info("server reports check-in already received", "seq", in.Seq)
		a.sw.pending = nil
		a.finishInflight(in)
		return checkinOutcome{delay: a.o.MinInterval}
	case ae.Transient():
		a.log.Warn("check-in failed; will retry same seq", "seq", in.Seq, "err", err)
		return checkinOutcome{delay: bo.DelayWithRetryAfter(attempt, ae.RetryAfter)}
	default:
		// 4xx: this exact body will never be accepted; drop it so the agent
		// is not wedged, and carry on with fresh data.
		a.log.Error("server rejected check-in payload; dropping it", "seq", in.Seq, "err", err)
		a.sw.pending = nil
		a.finishInflight(in)
		return checkinOutcome{delay: bo.DelayWithRetryAfter(attempt, ae.RetryAfter)}
	}
}

func (a *Agent) finishInflight(in *store.Inflight) {
	a.o.Store.ClearInflight()
	if err := a.ring.RemoveThrough(in.ThroughID); err != nil {
		a.log.Warn("ring cleanup", "err", err)
	}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (a *Agent) checkinSucceeded(ctx context.Context, in *store.Inflight, resp *api.CheckinResponse) checkinOutcome {
	if a.disabledN > 0 {
		a.log.Info("server answers again after module_disabled", "after_attempts", a.disabledN)
		a.disabledN, a.disabledLogged = 0, time.Time{}
	}
	a.finishInflight(in)
	a.checkins++
	a.observeResponse(resp.ServerTime, a.o.Now())
	probation := a.upd != nil && a.upd.InProbation()
	if probation {
		if err := a.upd.Confirm(); err != nil {
			a.log.Warn("confirming update", "err", err)
		} else {
			a.log.Info("new agent version confirmed healthy", "version", a.o.Version)
			_ = a.o.Store.Update(func(st *store.State) error {
				st.UpdateResult = &store.UpdateResultS{Version: a.o.Version, State: "ok"}
				return nil
			})
		}
	}
	now := a.o.Now().UTC()
	_ = a.o.Store.Update(func(st *store.State) error {
		st.LastCheckIn, st.LastError = now, ""
		if in.WithInventory {
			st.InventoryHash, st.InventorySentAt = in.InventoryHash, now
		}
		if in.WithMesh {
			st.MeshHash, st.MeshSentAt = in.MeshHash, now
		}
		st.ServerFeatures = slices.Clone(resp.Features) // the last word of the server; absence = none
		if resp.Config != nil {
			st.Checks = toStoreChecks(resp.Config.Checks)
			if resp.Config.CollectIntervalS > 0 {
				st.CollectIntervalS = resp.Config.CollectIntervalS
			}
			// The policy block only counts when the server also offered the feature: a server that never heard of policies sends neither.
			if p := resp.Config.Policy; p != nil && hasFeature(resp.Features, featurePolicies) {
				st.PolicyVersion, st.PolicyApplied, st.PolicyFeatures = p.Version, p.Applied, cloneFeatures(p.Features)
			} else {
				st.PolicyVersion, st.PolicyApplied, st.PolicyFeatures = "", false, nil
			}
		}
		if resp.NextCheckInS > 0 {
			st.CheckInIntervalS = resp.NextCheckInS
		}
		if resp.Status != "" {
			st.Status = resp.Status
		}
		if in.WithUpdate {
			st.UpdateResult = nil
		}
		if resp.SigningKeyID != "" {
			if st.SigningKeyID != "" && st.SigningKeyID != resp.SigningKeyID {
				a.log.Error("server signing key changed: jobs and updates will be refused until this device re-enrolls", "was", st.SigningKeyID, "now", resp.SigningKeyID)
				st.LastError = "signing key rotated on the server; re-enroll required"
			}
			if st.SigningKeyID == "" {
				st.SigningKeyID = resp.SigningKeyID
			}
		}
		if resp.MatchedAssetI != nil {
			st.MatchedAssetID = resp.MatchedAssetI
		}
		if probation && st.UpdateFailure != nil && st.UpdateFailure.Version != a.o.Version {
			// healthy on the new version: an older recorded failure is stale
			st.UpdateFailure = nil
		}
		return nil
	})
	if in.WithInventory {
		a.invPending = nil
	}
	if in.WithSoftware {
		a.ackSoftware(in, now)
	}
	if in.WithHypervisor {
		a.hv.Ack()
	}
	a.sw.resync = hasFeature(resp.Features, featureSoftware) && hasFeature(resp.Resync, resyncSoftware)
	a.noteSignedConfig(resp)
	if resp.Config != nil {
		a.noteSignedChecks(toStoreChecks(resp.Config.Checks))
	}
	a.applyRollovers(resp)
	a.configureLogs(resp)
	a.configureChange(resp)
	a.configureHypervisor(resp)
	a.configureInstant(resp)
	st, _ := a.o.Store.LoadState()

	// jobs: immediately when pending, otherwise a periodic safety poll
	if resp.JobsPending == nil || *resp.JobsPending > 0 || a.checkins%safetyJobPollEvery == 0 {
		_, _ = a.pollJobs(ctx)
	}
	if e := a.executor(); e != nil {
		e.Flush(ctx)
	}
	a.maybeUpdate(ctx, resp.Update, st)

	d := clampDur(resp.NextCheckInS, clampDur(st.CheckInIntervalS, defaultCheckIn, a.o.MinInterval), a.o.MinInterval)
	if st.Status == store.StatusPending || st.Status == store.StatusAmbiguous {
		if d < a.o.PendingInterval {
			d = a.o.PendingInterval
		}
	}
	if resp.JobsPending != nil && *resp.JobsPending > 0 {
		d = a.o.MinInterval // keep draining the queue
	} else if d = api.Jitter(d, intervalJitter, a.rand); d < a.o.MinInterval {
		d = a.o.MinInterval
	}
	// A Mesh agent is on the machine (or was just installed) but its node id is not read yet: come back on the retry schedule.
	if a.meshRep != nil {
		if r := a.meshRep.Retry(); r > 0 && d > r {
			d = r
		}
	}
	return checkinOutcome{delay: d, ok: true}
}

// configureLogs applies the log-collection config of a check-in response. Collection runs only while the LATEST response offered the
// feature and carried config.logs; any response that does not (an old server, the switch turned off, load being shed) stops it, and
// the local switch disable_logs overrides everything.
func (a *Agent) configureLogs(resp *api.CheckinResponse) {
	a.mu.Lock()
	off := a.cfg.DisableLogs
	a.mu.Unlock()
	if off || !logs.Supported() || !hasFeature(resp.Features, api.FeatureLogs) || resp.Config == nil {
		a.logs.Configure(nil)
		return
	}
	a.mu.Lock()
	vf := &jobs.Verifier{PublicKey: a.verifier.Key()}
	a.mu.Unlock()
	st, _ := a.o.Store.LoadState()
	seq, err := acceptLogsConfig(resp.Config.Logs, a.signingRequired(), a.bindingRequired(), vf.VerifyDomain, a.verifier.Device(), st.LogsConfigSeq)
	if err != nil {
		a.log.Error("log collection configuration refused", "err", err)
		a.logs.Configure(nil)
		return
	}
	if seq > st.LogsConfigSeq {
		_ = a.o.Store.Update(func(s *store.State) error { s.LogsConfigSeq = seq; return nil })
	}
	a.logs.Configure(logs.Normalize(api.ParseLogsConfig(resp.Config.Logs)))
}

// checkBoundToDevice refuses a signed check definition that names another device. A definition without device_id (every server so far) passes.
func checkBoundToDevice(raw []byte, deviceID string) error {
	var w struct {
		DeviceID json.RawMessage `json:"device_id"`
	}
	if json.Unmarshal(raw, &w) != nil || len(w.DeviceID) == 0 || string(w.DeviceID) == "null" {
		return nil
	}
	if strings.Trim(string(w.DeviceID), `"`) != deviceID {
		return errors.New("check definition is signed for a different device")
	}
	return nil
}

// LogsConfigSignDomain is the first line of the signed message of config.logs (domain separation from jobs, checks and the other configurations).
const LogsConfigSignDomain = "rivetit-logs-config-v1"

// acceptLogsConfig decides whether config.logs may be used. A signature, when present, must verify (domain-separated, over the canonical object).
//
// Binding (review CRR-2): the signed object carries device_id (a JSON STRING equal to this device) and seq (an integer). Once the server has announced
// signed_config >= 2, or require_signed_config is set (bindingRequired), BOTH are mandatory: a missing, null, non-string, empty or foreign device_id and
// a missing or lower seq are refused, so a config signed for another device or an older, wider one cannot be replayed. The same seq again is the
// current configuration (the server sends it at every check-in) and is accepted. Below that version (older servers) the members are optional, but
// when present they are checked strictly. It returns the sequence to remember. An unsigned block is accepted only while signing is not required.
func acceptLogsConfig(raw json.RawMessage, required, bindingRequired bool, verify func(domain string, raw []byte, sig string) error, deviceID string, lastSeq int) (int, error) {
	var w struct {
		Signature string          `json:"signature"`
		DeviceID  json.RawMessage `json:"device_id"`
		Seq       json.RawMessage `json:"seq"`
	}
	_ = json.Unmarshal(raw, &w)
	if w.Signature == "" {
		if required || bindingRequired {
			return lastSeq, errors.New("unsigned log configuration while signed configuration is required")
		}
		return lastSeq, nil
	}
	if err := verify(LogsConfigSignDomain, raw, w.Signature); err != nil {
		return lastSeq, err
	}
	if len(w.DeviceID) > 0 && string(w.DeviceID) != "null" {
		var id string
		if err := json.Unmarshal(w.DeviceID, &id); err != nil || id == "" {
			return lastSeq, errors.New("log configuration has a malformed device_id")
		}
		if id != deviceID {
			return lastSeq, errors.New("log configuration is signed for a different device")
		}
	} else if bindingRequired {
		return lastSeq, errors.New("log configuration is not bound to a device")
	}
	seq := lastSeq
	if len(w.Seq) > 0 && string(w.Seq) != "null" {
		var n int
		if err := json.Unmarshal(w.Seq, &n); err != nil || n < 0 {
			return lastSeq, errors.New("log configuration has a malformed seq")
		}
		if n < lastSeq {
			return lastSeq, errors.New("log configuration is older than one already accepted")
		}
		seq = n
	} else if bindingRequired {
		return lastSeq, errors.New("log configuration has no sequence number")
	}
	return seq, nil
}

// bindingRequired is true once the server announced signed_config >= 2 (config.logs carries device_id and seq) or the local switch is set; the
// announced version is remembered in memory and fails closed on an unreadable state, like signingRequired.
func (a *Agent) bindingRequired() bool {
	a.mu.Lock()
	local := a.cfg.RequireSignedConfig
	a.mu.Unlock()
	if local || a.signedSeen.Load() >= 2 {
		return true
	}
	st, err := a.o.Store.LoadState()
	return err != nil || st.SignedConfigV >= 2
}

// trustFrom computes the trusted release keys and whether verification is required from ONE loaded state (st, err): the embedded keys plus learned ones,
// minus revoked ones. A read error trusts nothing and requires verification.
func trustFrom(st store.State, err error) ([]ed25519.PublicKey, bool) {
	if err != nil {
		return nil, true
	}
	keys := append(update.ParseKeys(update.EmbeddedReleaseKeys), update.ParseKeys(strings.Join(st.ReleaseKeys, ","))...)
	revoked := map[string]bool{}
	for _, r := range st.ReleaseRevoked {
		revoked[r] = true
	}
	var out []ed25519.PublicKey
	seen := map[string]bool{}
	for _, k := range keys {
		id := base64.StdEncoding.EncodeToString(k)
		if !revoked[id] && !seen[id] {
			seen[id] = true
			out = append(out, k)
		}
	}
	required := len(update.ParseKeys(update.EmbeddedReleaseKeys)) > 0 || len(st.ReleaseKeys) > 0 || len(st.ReleaseRevoked) > 0 || st.ReleaseRolloverSeq > 0 ||
		update.IsReleaseBuild() // Chain C step 2: a release-stamped build never falls back to the instance key alone
	return out, required
}

// releaseTrust is the update Manager's single, consistent read of the trust state (review R4-1 polish): a read error is reported as such, never as an
// empty key set.
func (a *Agent) releaseTrust() ([]ed25519.PublicKey, bool, error) {
	st, err := a.o.Store.LoadState()
	if err != nil {
		return nil, true, err
	}
	keys, required := trustFrom(st, nil)
	return keys, required, nil
}

// releaseKeys is the trusted release public key set (embedded + learned - revoked); an unreadable state trusts nothing.
func (a *Agent) releaseKeys() []ed25519.PublicKey {
	st, err := a.o.Store.LoadState()
	keys, _ := trustFrom(st, err)
	return keys
}

// releaseRequired is true once release keys have ever been configured, or the state cannot be read.
func (a *Agent) releaseRequired() bool {
	st, err := a.o.Store.LoadState()
	_, req := trustFrom(st, err)
	return req
}

// applyRollovers applies the single message and the chain of a response, in sequence order (each must be the next one), so an agent that missed one
// catches up in the same check-in.
func (a *Agent) applyRollovers(resp *api.CheckinResponse) {
	var all []api.ReleaseRollover
	if resp.ReleaseRollover != nil {
		all = append(all, *resp.ReleaseRollover)
	}
	all = append(all, resp.ReleaseRollovers...)
	if len(all) > 32 {
		all = all[:32]
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Seq < all[j].Seq })
	for i := range all {
		a.applyRollover(&all[i])
	}
}

// applyRollover applies a signed release key rollover message (ignored when it does not verify or is not the next sequence number): it adds the new
// key and retires the revoked ones.
func (a *Agent) applyRollover(r *api.ReleaseRollover) {
	if r == nil {
		return
	}
	st, _ := a.o.Store.LoadState()
	if !a.trustIntact(st) {
		return // EXEC-A1-4: a rollover is verified with release keys read from state.json, which no longer holds the pinned trust
	}
	res, err := update.VerifyRollover(a.releaseKeys(), st.ReleaseRolloverSeq, *r)
	if err != nil {
		a.log.Warn("release key rollover refused", "err", err)
		return
	}
	var written store.State
	if err := a.o.Store.Update(func(s *store.State) error {
		s.ReleaseKeys = append(s.ReleaseKeys, base64.StdEncoding.EncodeToString(res.NewKey))
		s.ReleaseRevoked = append(s.ReleaseRevoked, res.Revoked...)
		s.ReleaseRolloverSeq = r.Seq
		written = *s
		return nil
	}); err == nil {
		a.pinTrust(written) // the agent's own, verified change
	}
	a.log.Info("release signing key rolled over", "seq", r.Seq, "revoked", len(res.Revoked))
}

// updateDisabled is the local disable_update switch.
func (a *Agent) updateDisabled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.DisableUpdate
}

// signingRequired reports whether unsigned check definitions and log configurations are refused: the local switch, or a server that announced
// signed_config >= 1 at any time.
func (a *Agent) signingRequired() bool {
	a.mu.Lock()
	local := a.cfg.RequireSignedConfig
	a.mu.Unlock()
	if local {
		return true
	}
	if a.signedSeen.Load() >= 1 {
		return true // remembered in memory once a server announced it: a later state.json problem cannot unset it
	}
	st, err := a.o.Store.LoadState()
	if err != nil {
		return true // unreadable state: fail closed (review CRR-3)
	}
	return st.SignedConfigV >= 1
}

// checkSigningRequired is RequireSigned of the check runner: signingRequired (the server announced signed_config, or require_signed_config), or
// (CORE-AGENT-4, Chain G) this server has already delivered a check list in which EVERY check carried a valid signature. Core servers sign every
// check type whatever signed_config says (RmmSettings::signCheckList), so from the first fully signed list on an unsigned check can only have been
// injected on the way (a TLS-inspecting proxy, a tampered response) and is refused, without waiting for an administrator to switch signed_config on.
// A server that has never signed everything (an older one, the e2e fake server) keeps the old behaviour. config.json "allow_unsigned_checks": true
// turns this learned requirement (only this one) off; a new enrolment forgets it. config.logs is not covered: older servers signed checks before
// they signed it.
func (a *Agent) checkSigningRequired() bool {
	if a.signingRequired() {
		return true
	}
	a.mu.Lock()
	allow := a.cfg.AllowUnsignedChecks
	a.mu.Unlock()
	if allow {
		return false
	}
	if a.checksSigned.Load() {
		return true
	}
	st, err := a.o.Store.LoadState()
	return err != nil || st.ChecksSignedSeen
}

// noteSignedChecks learns that this server signs its checks: a non-empty list where every definition verifies against the pinned key.
func (a *Agent) noteSignedChecks(checks []store.CheckSpec) {
	if len(checks) == 0 || a.checksSigned.Load() || a.col == nil || a.col.VerifyCheck == nil {
		return
	}
	for _, c := range checks {
		if c.Signature == "" || a.col.VerifyCheck(c) != nil {
			return
		}
	}
	a.checksSigned.Store(true)
	_ = a.o.Store.Update(func(s *store.State) error { s.ChecksSignedSeen = true; return nil })
	a.log.Info("this server signs every check definition: unsigned checks are refused from now on")
}

// noteSignedConfig remembers the highest signing contract version the server announced.
func (a *Agent) noteSignedConfig(resp *api.CheckinResponse) {
	if resp.Config == nil || resp.Config.SignedConfig <= 0 {
		return
	}
	if v := int32(resp.Config.SignedConfig); v > a.signedSeen.Load() {
		a.signedSeen.Store(v)
	}
	_ = a.o.Store.Update(func(s *store.State) error {
		if resp.Config.SignedConfig > s.SignedConfigV {
			s.SignedConfigV = resp.Config.SignedConfig
		}
		return nil
	})
}

// configureChange applies the change-monitoring config of a check-in response.
// Monitoring runs only while the LATEST response offered the feature and carried a
// config.change; any response that does not (an old server, the switch turned off,
// load being shed) stops it, and the local switch disable_change overrides
// everything. A configuration whose signature does not verify is refused (and
// logged): the last good one stays in force.
func (a *Agent) configureChange(resp *api.CheckinResponse) {
	a.mu.Lock()
	off := a.cfg.DisableChange
	a.mu.Unlock()
	if off {
		a.chg.Wipe() // the local switch: nothing stays on disk
		return
	}
	if !change.Supported() || !hasFeature(resp.Features, api.FeatureChange) || resp.Config == nil || len(resp.Config.Change) == 0 {
		_ = a.chg.Configure(nil)
		return
	}
	_ = a.chg.Configure(resp.Config.Change)
}

// updateTransientLimit is how many temporary failures one version may have before it is recorded as failed (a build whose selftest always times
// out must not be downloaded every ten minutes for ever; review CR9).
const updateTransientLimit = 6

// noteUpdateFailure records one temporary failure of version. It returns the back-off before that version is tried again and whether the version is to
// be given up: only repeated SELFTEST TIMEOUTS count for that, counted on their own, so a few network errors plus one slow selftest never add up to a
// permanent failure (review R3-5).
func (a *Agent) noteUpdateFailure(version string, err error) (backoff time.Duration, giveUp bool) {
	if a.updTransient == nil {
		a.updTransient, a.updSelfTest = map[string]int{}, map[string]int{}
	}
	a.updTransient[version]++
	if errors.Is(err, update.ErrSelfTestTimeout) || errors.Is(err, update.ErrSelfTestFailed) {
		a.updSelfTest[version]++
		giveUp = a.updSelfTest[version] >= updateTransientLimit
	}
	return updateBackoff(a.updTransient[version]), giveUp
}

// updateBackoff is the pause before the same version is tried again after the n-th temporary failure: 10 minutes, doubling, at most 24 hours. A
// version is never given up for network, 429/5xx or shutdown errors (an on-path attacker or a flaky CDN must not be able to block a security update
// for good, review CRR-7).
func updateBackoff(n int) time.Duration {
	d := updateRetryPause
	for i := 1; i < n && d < 24*time.Hour; i++ {
		d *= 2
	}
	return min(d, 24*time.Hour)
}

// updateRetryPause is how long a temporary self-update failure waits before the same version is tried again.
const updateRetryPause = 10 * time.Minute

// updateFailureMemory is how long a recorded permanent failure of one version blocks it; afterwards the version is tried again (VULN-L2).
const updateFailureMemory = 24 * time.Hour

// checkinBodyMax is the largest check-in body the agent builds: the request cap minus a margin for the retry-time clock correction fields.
const checkinBodyMax = api.MaxRequestBytes - 32<<10

// hypervisorBodyMax keeps a check-in carrying a hypervisor block clear of the server's 1 MiB body cap.
const hypervisorBodyMax = 900 << 10

// configureHypervisor applies config.hypervisor of a check-in response. Collection runs only while the LATEST response offered the
// feature with a signed configuration; any response that does not (an old server, the switch off, load shedding) stops it, and the
// local switch disable_hypervisor overrides everything. A configuration that does not verify is refused and the last good one stays.
func (a *Agent) configureHypervisor(resp *api.CheckinResponse) {
	a.mu.Lock()
	off := a.cfg.DisableHypervisor
	a.mu.Unlock()
	if off || !hypervisor.Supported() || !hasFeature(resp.Features, api.FeatureHypervisor) || resp.Config == nil || len(resp.Config.Hypervisor) == 0 {
		_ = a.hv.Configure(nil)
		return
	}
	_ = a.hv.Configure(resp.Config.Hypervisor)
}

// pollJobs fetches the jobs this device may run now and hands them to the executor; it returns how many there were. The check-in loop and the
// instant delivery signal both call it.
func (a *Agent) pollJobs(ctx context.Context) (int, error) {
	a.jobsMu.Lock()
	defer a.jobsMu.Unlock()
	a.mu.Lock()
	off, restarting := a.cfg.DisableJobs, a.restart
	a.mu.Unlock()
	if off || restarting { // a new version is staged: the process ends in a moment and the next one fetches the jobs
		return 0, nil
	}
	list, err := a.api().Jobs(ctx)
	if err != nil {
		var ae *api.APIError
		if errors.As(err, &ae) && ae.Revoked() {
			a.goDormant(revokedMessage)
			return 0, nil
		}
		a.log.Warn("job poll failed", "err", err)
		return 0, err
	}
	if e := a.executor(); e != nil && len(list) > 0 {
		e.Submit(list)
	}
	return len(list), nil
}

func (a *Agent) maybeUpdate(ctx context.Context, man *api.UpdateManifest, st store.State) {
	if man == nil || a.upd == nil || a.upd.InProbation() || a.updateDisabled() {
		return
	}
	if f := st.UpdateFailure; f != nil && f.Version == man.Version && a.o.Now().Sub(f.At) < updateFailureMemory {
		return // do not retry a version that already failed (until updateFailureMemory has passed: VULN-L2)
	}
	if a.o.Now().Before(a.updRetryAt[man.Version]) { // per version: a long back-off of 1.2.0 must not delay a newly published 1.2.1
		return
	}
	a.jobsMu.Lock() // from the idle check to the restart no new job may arrive through the instant delivery signal
	defer a.jobsMu.Unlock()
	// The restart that follows kills a running job's process (a package manager or installer mid-transaction): wait for an idle executor. The server
	// offers the manifest again at the next check-in (CORE-DS-49).
	if e := a.executor(); e != nil && !e.Idle() {
		a.log.Info("update offered but jobs are running; will apply it when they have finished", "version", man.Version)
		return
	}
	if !a.trustIntact(st) {
		return // EXEC-A1-4: state.json no longer holds the trust this process pinned (logged); not a failed version
	}
	pub, err := base64.StdEncoding.DecodeString(st.SigningPublicKey)
	if err != nil {
		return
	}
	a.mu.Lock()
	cfg, c := a.cfg, a.client
	a.mu.Unlock()
	hosts := append([]string{c.Host()}, cfg.UpdateHosts...)
	restart, err := a.upd.Apply(ctx, *man, ed25519.PublicKey(pub), c.HTTPClient(), c.Host(), a.token(), hosts)
	var backoff time.Duration
	var giveUp bool
	if err != nil && update.Transient(err) {
		backoff, giveUp = a.noteUpdateFailure(man.Version, err)
	}
	if err != nil && update.Transient(err) && !giveUp {
		// shutdown, timeout, network, 429/5xx, slow selftest: keep the version eligible and try again after a pause (CORE-DS-15)
		a.log.Warn("update attempt failed (temporary); will try again", "version", man.Version, "err", err)
		if a.updRetryAt == nil {
			a.updRetryAt = map[string]time.Time{}
		}
		a.updRetryAt[man.Version] = a.o.Now().Add(backoff)
		return
	}
	if err != nil {
		a.log.Error("update failed", "version", man.Version, "err", err)
		_ = a.o.Store.Update(func(s *store.State) error {
			s.UpdateFailure = &store.UpdateFailure{Version: man.Version, Reason: trunc(err.Error(), 250), At: a.o.Now().UTC()}
			s.UpdateResult = &store.UpdateResultS{Version: man.Version, State: "failed", Detail: trunc(err.Error(), 200)}
			return nil
		})
		return
	}
	delete(a.updTransient, man.Version)
	delete(a.updSelfTest, man.Version)
	delete(a.updRetryAt, man.Version)
	if restart {
		a.log.Info("update staged and activated; restarting", "version", man.Version)
		a.mu.Lock()
		a.restart = true
		a.mu.Unlock()
	}
}

func (a *Agent) restartWanted() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.restart
}

// ---- main loop ----

func (a *Agent) wait(ctx context.Context, d time.Duration) bool {
	if a.o.WaitFn != nil {
		return a.o.WaitFn(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run is the agent main loop. It returns nil on ctx cancellation and
// ErrRestartRequested when an update/rollback needs the process replaced.
func (a *Agent) Run(ctx context.Context) error {
	a.runCtx = ctx
	if a.upd != nil {
		rolled, fail, err := a.upd.OnStart()
		if err != nil {
			a.log.Error("update state", "err", err)
		}
		if fail != nil {
			a.log.Error("agent update failed and was rolled back", "version", fail.Version, "reason", fail.Reason)
			_ = a.o.Store.Update(func(s *store.State) error {
				s.UpdateFailure = fail
				s.UpdateResult = &store.UpdateResultS{Version: fail.Version, State: "rolled_back", Detail: trunc(fail.Reason, 200)}
				return nil
			})
		}
		if rolled {
			a.log.Error("new version failed its health check; rolled back to the last good binary; restarting")
			return ErrRestartRequested
		}
	}
	a.log.Info("agent starting", "version", a.o.Version, "state_dir", a.o.Store.Dir)
	if err := a.buildClient(); err != nil {
		a.log.Error("configuration error (agent will keep retrying)", "err", err)
	}
	st, _ := a.o.Store.LoadState()
	a.syncVerifier(st)
	a.newExecutor(ctx)
	logsCtx, stopLogs := context.WithCancel(ctx)
	logsDone := make(chan struct{})
	go func() {
		defer close(logsDone)
		a.logs.Run(logsCtx)
	}()
	chgCtx, stopChg := context.WithCancel(ctx)
	chgDone := make(chan struct{})
	go func() {
		defer close(chgDone)
		a.chg.Run(chgCtx)
	}()
	instCtx, stopInst := context.WithCancel(ctx)
	instDone := make(chan struct{})
	go func() {
		defer close(instDone)
		a.runInstant(instCtx)
	}()
	defer func() {
		stopInst()
		<-instDone
		stopChg()
		<-chgDone
		stopLogs() // Run also returns when the loop ends for a restart, with ctx still alive
		<-logsDone
		if e := a.executor(); e != nil {
			e.Halt()
			e.Wait()
		}
	}()

	var nextSample, nextCheckin time.Time
	attempt, enrollAttempt := 0, 0
	for ctx.Err() == nil {
		st, err := a.o.Store.LoadState()
		if err != nil {
			a.log.Error("state unreadable", "err", err)
			a.wait(ctx, dormantPoll)
			continue
		}
		if !st.Dormant && a.token() != "" {
			a.trustIntact(st) // EXEC-A1-4: log a trust change made behind the agent's back as soon as it is seen
		}
		if st.Dormant {
			if !a.loggedDormant {
				a.log.Error(revokedMessage, "reason", st.DormantReason)
				a.loggedDormant = true
			}
			// no network traffic, no spinning: re-read local state once a minute
			a.wait(ctx, dormantPoll)
			continue
		}
		if a.loggedDormant { // a human re-enrolled
			a.loggedDormant = false
			if e := a.executor(); e != nil {
				e.Halt()
				e.Wait()
			}
			a.syncVerifier(st)
			a.newExecutor(ctx)
			nextSample, nextCheckin = time.Time{}, time.Time{}
		}
		if a.token() == "" {
			if d := a.tryPendingEnroll(ctx, &enrollAttempt); d > 0 {
				a.wait(ctx, d)
				continue
			}
			if a.token() == "" {
				if !a.loggedNoToken {
					a.log.Warn("not enrolled: run `rivetit-agent enroll --token ...`; waiting")
					a.loggedNoToken = true
				}
				a.wait(ctx, dormantPoll)
				continue
			}
		}
		a.loggedNoToken = false
		if a.api() == nil {
			if err := a.buildClient(); err != nil {
				a.wait(ctx, dormantPoll)
				continue
			}
		}

		now := a.o.Now()
		if !now.Before(nextSample) {
			a.sample(ctx)
			cd := clampDur(st.CollectIntervalS, defaultCollect, a.o.MinInterval)
			if st.Status == store.StatusPending || st.Status == store.StatusAmbiguous {
				cd = max(cd, a.o.PendingInterval)
			}
			nextSample = now.Add(cd)
		}
		if !now.Before(nextCheckin) {
			out := a.checkIn(ctx, attempt)
			if out.ok || out.disabled {
				attempt = 0
			} else {
				attempt++
			}
			nextCheckin = a.o.Now().Add(out.delay)
			if a.restartWanted() {
				return ErrRestartRequested
			}
		}
		if a.upd != nil {
			if rolled, err := a.upd.Watchdog(); err != nil {
				a.log.Error("watchdog", "err", err)
			} else if rolled {
				a.log.Error("health deadline passed without a successful check-in; rolled back; restarting")
				return ErrRestartRequested
			}
		}
		next := nextSample
		if nextCheckin.Before(next) {
			next = nextCheckin
		}
		d := next.Sub(a.o.Now())
		if d < 0 {
			d = 0
		}
		a.wait(ctx, min(d, dormantPoll))
	}
	return nil
}

// tryPendingEnroll uses a stored one-shot enrollment token (install ran while
// offline). Returns a delay when the caller should wait before continuing.
func (a *Agent) tryPendingEnroll(ctx context.Context, attempt *int) time.Duration {
	et, err := a.o.Store.LoadEnrollToken()
	if err != nil || et == "" {
		return 0
	}
	if _, err := a.Enroll(ctx, et); err != nil {
		var ae *api.APIError
		if errors.As(err, &ae) && !ae.Transient() {
			a.log.Error("enrollment token rejected; discarding it", "err", err)
			a.o.Store.DropEnrollToken()
			return 0
		}
		if ae != nil && ae.ModuleDisabled() {
			o := a.moduleDisabled(ae)
			return max(o.delay, a.o.MinInterval)
		}
		*attempt++
		bo := api.DefaultBackoff()
		var ra time.Duration
		if ae != nil {
			ra = ae.RetryAfter
		}
		d := bo.DelayWithRetryAfter(*attempt, ra)
		a.log.Warn("enrollment failed; will retry", "in", d.Round(time.Second), "err", err)
		return max(d, a.o.MinInterval)
	}
	*attempt = 0
	return 0
}

// ---- status ----

// Describe renders a human status for the `status` command.
func Describe(st store.State, cfg store.Config, tokenPresent bool) string {
	var b strings.Builder
	host := cfg.ServerURL
	if u, err := url.Parse(cfg.ServerURL); err == nil && u.Host != "" {
		host = u.Host
	}
	fmt.Fprintf(&b, "server:      %s\n", host)
	fmt.Fprintf(&b, "install id:  %s\n", orNone(st.InstallID))
	fmt.Fprintf(&b, "device id:   %s\n", orNone(st.DeviceID))
	fmt.Fprintf(&b, "state:       %s\n", statusText(st, tokenPresent))
	if st.MatchedAssetID != nil {
		fmt.Fprintf(&b, "asset:       #%d\n", *st.MatchedAssetID)
	}
	if !st.LastCheckIn.IsZero() {
		fmt.Fprintf(&b, "last check-in: %s (%s ago)\n", st.LastCheckIn.Format(time.RFC3339), time.Since(st.LastCheckIn).Round(time.Second))
	} else {
		fmt.Fprintf(&b, "last check-in: never\n")
	}
	fmt.Fprintf(&b, "check-in seq: %d\n", st.Seq)
	if st.LastError != "" {
		fmt.Fprintf(&b, "last error:  %s\n", st.LastError)
	}
	if st.UpdateFailure != nil {
		fmt.Fprintf(&b, "update:      FAILED %s: %s\n", st.UpdateFailure.Version, st.UpdateFailure.Reason)
	}
	if st.PolicyVersion != "" {
		applied := "no policy applies (instance defaults)"
		if st.PolicyApplied {
			applied = "applied"
		}
		fmt.Fprintf(&b, "policy:      %s (%s)\n", trunc(st.PolicyVersion, 12), applied)
	}
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func statusText(st store.State, tokenPresent bool) string {
	switch {
	case st.Dormant:
		return "DORMANT - credential revoked by the server. " + st.DormantReason + " Re-enroll with a new token."
	case !tokenPresent:
		return "not enrolled"
	}
	switch st.Status {
	case store.StatusLinked:
		return "enrolled and linked to an asset"
	case store.StatusPending:
		return "enrolled, WAITING FOR ADMIN APPROVAL (an administrator must approve this device in RivetIT); checking in at a low rate"
	case store.StatusAmbiguous:
		return "enrolled, AMBIGUOUS asset match (an administrator must choose the correct asset in RivetIT); checking in at a low rate"
	}
	return "enrolled (" + st.Status + ")"
}

// scanVolumes is the volume list of the storage_scan job: the same disks the inventory reports.
func (a *Agent) scanVolumes(ctx context.Context) ([]remote.Volume, error) {
	ds, err := a.col.P.Disks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]remote.Volume, 0, len(ds))
	for _, d := range ds {
		out = append(out, remote.Volume{Mount: d.Mount, FS: d.FS, Total: d.Total, Free: d.Free})
	}
	return out, nil
}

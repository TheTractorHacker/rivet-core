//go:build !windows

package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/remote"
)

// nonScriptTypes are every job type that is not a script: they run inside the agent, as root/SYSTEM, whatever the job says (reboot, collect,
// the remote tools including file_put and the MeshCentral install, patching including patch_configure, software deployment).
func nonScriptTypes() []string {
	var out []string
	for _, t := range append(append(append([]string{TypeReboot, TypeCollect}, RemoteTypes...), PatchTypes...), SoftwareTypes...) {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// EXEC-B1-4: only a script job can run as the restricted account. Every other job type is carried out by the agent itself, as root/SYSTEM:
// a reboot, the inventory, a service or process action, a file written with file_put (the agent's own config.json included), a MeshCentral
// install, a Windows Update policy change, a software install. Accepting such a job "in the restricted context" would run it as root. Before
// this change it did: the context was established and then ignored by the handler. Now Verify refuses it (policy,
// execution_context_job_type) and nothing is established or run.
func TestANonScriptJobIsNeverRunInARestrictedContext(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	e.Verifier.Contexts = []string{ContextRestricted, ContextCurrentUser}
	fc := &fakeContext{dir: t.TempDir(), env: []string{"PATH=/usr/bin:/bin"}}
	e.Contexts = map[string]ContextRunner{ContextRestricted: fc, ContextCurrentUser: fc}
	var mu sync.Mutex
	ran := map[string]bool{}
	e.Remote = map[string]remote.Handler{}
	for _, typ := range append(append(append([]string{}, RemoteTypes...), PatchTypes...), SoftwareTypes...) {
		typ := typ
		e.Remote[typ] = func(context.Context, json.RawMessage, int) remote.Result {
			mu.Lock()
			ran[typ] = true
			mu.Unlock()
			return remote.Result{OK: true, Output: `{"v":1,"ok":true}`}
		}
	}
	collected := false
	e.Collect = func(context.Context) (string, error) { collected = true; return "{}", nil }
	reboot := &fakeReboot{}
	e.Rebooter = reboot
	start(t, e)
	var list []api.Job
	types := nonScriptTypes()
	for i, typ := range types {
		f := baseJob("t"+typ, "")
		f["type"] = typ
		f["execution_context"] = ContextRestricted
		if i%2 == 1 {
			f["execution_context"] = ContextCurrentUser
		}
		delete(f, "script")
		f["script"] = ""
		list = append(list, k.signJob(t, f))
	}
	e.Submit(list)
	waitReports(t, rep, len(types))
	waitIdle(t, e)
	for _, typ := range types {
		r := reportOf(t, rep, "t"+typ, StateRefused)
		if r.Reason != RefusePolicy || !strings.Contains(r.Output, "execution_context_job_type") || r.ExitCode != nil {
			t.Errorf("%s: %+v", typ, r)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ran) != 0 || collected || reboot.called != 0 {
		t.Fatalf("ran in the agent as root: handlers %v, collect %v, reboot %d", ran, collected, reboot.called)
	}
	if b, _, _, _ := fc.counts(); b != 0 {
		t.Fatalf("the context was established %d times for jobs that cannot run in it", b)
	}
}

// The same rule in Verify itself, for every caller of the Verifier, and the system context of those types unchanged.
func TestVerifyAllowsANonSystemContextOnlyForScripts(t *testing.T) {
	k := newKeys(t)
	v := &Verifier{PublicKey: k.pub, DeviceID: "dev-1", Contexts: []string{ContextRestricted}}
	for _, typ := range nonScriptTypes() {
		f := baseJob("v-"+typ, "")
		f["type"] = typ
		if err := v.Verify(k.signJob(t, f)); err != nil {
			t.Errorf("%s (system): %v", typ, err)
		}
		f["execution_context"] = ContextRestricted
		if err := v.Verify(k.signJob(t, f)); !errors.Is(err, ErrContextJobType) {
			t.Errorf("%s (restricted): %v", typ, err)
		}
	}
	for _, typ := range []string{TypeShell, TypePython, TypePowerShell} {
		f := baseJob("s-"+typ, "echo hi")
		f["type"] = typ
		f["execution_context"] = ContextRestricted
		if err := v.Verify(k.signJob(t, f)); err != nil {
			t.Errorf("%s (restricted): %v", typ, err)
		}
	}
}

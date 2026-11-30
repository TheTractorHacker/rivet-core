package jobs

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rivetit-agent/internal/api"
)

// signRaw signs a job object given as literal JSON (so member order, spelling and duplicates are exactly as written) and delivers it through
// api.UnmarshalJobs like the client does.
func (k keys) signRaw(t testing.TB, obj string) api.Job {
	t.Helper()
	canon, err := Canonical([]byte(obj))
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, canon))
	delivered := strings.TrimSuffix(strings.TrimSpace(obj), "}") + `,"signature":"` + sig + `"}`
	list, err := api.UnmarshalJobs([]byte(`{"jobs":[` + delivered + `]}`))
	if err != nil || len(list) != 1 {
		t.Fatalf("decode: %v", err)
	}
	return list[0]
}

func jobJSON(id, extra string) string {
	now := time.Now().UTC()
	return `{"job_id":"` + id + `","device_id":"dev-1","attempt":1,"type":"` + ScriptType() + `","script":"echo hi","params":{},"timeout_s":20,` +
		`"max_output_bytes":4096,"issued_at":"` + now.Format(time.RFC3339) + `","expires_at":"` + now.Add(time.Hour).Format(time.RFC3339) + `"` + extra + `}`
}

// A signed member the agent does not know is refused, not ignored: before strict decoding a job carrying e.g. execution_context or run_as
// verified and ran as root/SYSTEM with the member silently dropped.
func TestSignedJobWithUnknownMemberIsRefused(t *testing.T) {
	k := newKeys(t)
	v := &Verifier{PublicKey: k.pub, DeviceID: "dev-1"}
	if err := v.Verify(k.signRaw(t, jobJSON("ok", ""))); err != nil {
		t.Fatalf("legacy job shape refused: %v", err)
	}
	for name, extra := range map[string]string{
		"unknown member":           `,"run_as":"user"`,
		"case variant of script":   `,"Script":"rm -rf /tmp/x"`,
		"case variant of type":     `,"TYPE":"reboot"`,
		"long-s variant of script": `,"` + "\u017F" + `cript":"x"`,
		"case variant of timeout":  `,"timeout_S":1`,
		"wrong member type":        `,"user_session":5`,
	} {
		j := k.signRaw(t, jobJSON("x", extra))
		if j.DecodeErr == nil {
			t.Errorf("%s: decoded without error", name)
		}
		if err := v.Verify(j); !errors.Is(err, ErrInvalidJob) {
			t.Errorf("%s: want ErrInvalidJob, got %v", name, err)
		}
		if j.JobID != "x" || j.Attempt != 1 {
			t.Errorf("%s: job_id/attempt not recovered for the refusal report: %q %d", name, j.JobID, j.Attempt)
		}
	}
	// an unsigned or forged object with an unknown member stops at the signature, as before
	j := k.signRaw(t, jobJSON("y", `,"run_as":"user"`))
	j.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := v.Verify(j); !errors.Is(err, ErrBadSignature) {
		t.Errorf("forged: want ErrBadSignature, got %v", err)
	}
}

// One undecodable job does not hide the others in the same response (it used to fail the whole batch).
func TestOneBadJobDoesNotBlockTheBatch(t *testing.T) {
	list, err := api.UnmarshalJobs([]byte(`{"jobs":[{"job_id":"bad","attempt":"1"},{"job_id":"bad2","x":1},7,{"job_id":"good","attempt":2}]}`))
	if err != nil || len(list) != 4 {
		t.Fatalf("%v %d", err, len(list))
	}
	if list[0].DecodeErr == nil || list[1].DecodeErr == nil || list[2].DecodeErr == nil || list[3].DecodeErr != nil {
		t.Fatalf("decode errors: %v | %v | %v | %v", list[0].DecodeErr, list[1].DecodeErr, list[2].DecodeErr, list[3].DecodeErr)
	}
	if list[1].JobID != "bad2" || list[3].JobID != "good" || list[3].Attempt != 2 {
		t.Fatalf("%+v %+v", list[1], list[3])
	}
	if _, err := api.UnmarshalJobs([]byte(`{"jobs":[],"Jobs":[{}]}`)); err == nil {
		t.Fatal("a case-variant envelope member was accepted")
	}
}

func TestExecutionContextFailsClosed(t *testing.T) {
	k := newKeys(t)
	v := &Verifier{PublicKey: k.pub, DeviceID: "dev-1"}
	for _, c := range []string{ContextRestricted, ContextCurrentUser, "SYSTEM", "root", "", "x"} {
		extra := `,"execution_context":` + mustJSON(c)
		j := k.signRaw(t, jobJSON("c", extra))
		err := v.Verify(j)
		if c == "" {
			if err != nil {
				t.Errorf("explicit empty context: %v", err)
			}
			continue
		}
		if !errors.Is(err, ErrContextUnsupported) {
			t.Errorf("context %q: want ErrContextUnsupported, got %v", c, err)
		}
	}
	if err := v.Verify(k.signRaw(t, jobJSON("s", `,"execution_context":"system"`))); err != nil {
		t.Errorf("explicit system context refused: %v", err)
	}
	if err := v.Verify(k.signRaw(t, jobJSON("u", `,"execution_context":"current_user","user_session":""`))); !errors.Is(err, ErrContextUnsupported) {
		t.Errorf("current_user with session: %v", err)
	}
	if err := v.Verify(k.signRaw(t, jobJSON("u2", `,"user_session":"bob"`))); !errors.Is(err, ErrInvalidJob) {
		t.Errorf("user_session on a system job: %v", err)
	}
	// an agent that implements a context (lanes B1/B2 set Verifier.Contexts) accepts it, and only it
	v2 := &Verifier{PublicKey: k.pub, DeviceID: "dev-1", Contexts: []string{ContextRestricted}}
	if err := v2.Verify(k.signRaw(t, jobJSON("r", `,"execution_context":"restricted"`))); err != nil {
		t.Errorf("implemented context refused: %v", err)
	}
	if err := v2.Verify(k.signRaw(t, jobJSON("r2", `,"execution_context":"restricted","user_session":"bob"`))); !errors.Is(err, ErrInvalidJob) {
		t.Errorf("user_session on a restricted job: %v", err)
	}
	if err := v2.Verify(k.signRaw(t, jobJSON("r3", `,"execution_context":"current_user"`))); !errors.Is(err, ErrContextUnsupported) {
		t.Errorf("unimplemented context accepted: %v", err)
	}
	// the device check still comes first: a context job for another device is ErrWrongDevice
	j := k.signRaw(t, strings.Replace(jobJSON("d", `,"execution_context":"restricted"`), `"dev-1"`, `"dev-2"`, 1))
	if err := v.Verify(j); !errors.Is(err, ErrWrongDevice) {
		t.Errorf("other device: %v", err)
	}
}

// End to end through the executor: a signed restricted job is never executed (it used to run as the agent's own user, root/SYSTEM).
func TestExecutorNeverRunsAnUnsupportedContextJob(t *testing.T) {
	k := newKeys(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	f := baseJob("ctx1", "touch "+marker)
	if ScriptType() == TypePowerShell {
		f["script"] = "New-Item -ItemType File -Path '" + marker + "'"
	}
	f["execution_context"] = ContextRestricted
	e.Start(t.Context())
	e.Submit([]api.Job{k.signJob(t, f)})
	time.Sleep(300 * time.Millisecond)
	e.Halt()
	e.Wait()
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a restricted-context job was executed in the agent's own (system) context")
	}
	for _, s := range rep.states("ctx1") {
		if s == StateRunning || s == StateSucceeded || s == StateFailed {
			t.Fatalf("job reached state %q", s)
		}
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

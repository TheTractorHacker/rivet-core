package secconfig

import (
	"context"
	"encoding/json"

	"rivetit-agent/internal/remote"
)

// Apply is sec_config_apply. It reports every state it passed. A refusal before any state (bad parameters, wrong OS or provider) is a plain
// failure the executor reports as "cannot launch"; from `downloading` on the job output is a Report the server turns into deployment states.
func (e Engine) Apply(ctx context.Context, raw json.RawMessage, maxOut int) remote.Result {
	p, err := ParseApplyParams(raw)
	if err != nil {
		return remote.Cannot(DetailInvalidParams)
	}
	if !e.supported() {
		return remote.Cannot(DetailUnsupported)
	}
	if p.OS != e.goos() {
		return remote.Cannot(DetailOSMismatch)
	}
	if e.StateDir == "" {
		return remote.Cannot(DetailNoStateDir)
	}
	applyMu.Lock()
	defer applyMu.Unlock()

	rep := &Report{Provider: p.Provider, File: p.File, OS: p.OS, Revision: p.Revision}
	fail := func(detail string) remote.Result {
		rep.state(StFailed)
		rep.Detail = detail
		return e.result(rep, maxOut)
	}

	// downloading: the body travelled inside the signed job; here it is assembled and its hash checked against the one the job states
	rep.state(StDownloading)
	if SumHex([]byte(p.Body)) != p.SHA256 {
		return fail(DetailHashMismatch)
	}

	rep.state(StValidating)
	if err := ValidateBody(p.File, p.Body); err != nil {
		return fail(DetailInvalidConfig)
	}
	t, why := e.resolve(p.File)
	if why != "" {
		return fail(why)
	}
	svc := e.service(ctx, p.File)
	if svc == "" {
		return fail(DetailReloadFailed) // no allowed service to restart or to check: a change that cannot be verified is not made
	}

	// The body replaces the whole file. A directive that makes the daemon drop its privileges (clamd's `User`, freshclam's `DatabaseOwner`) is not on
	// the list a job may set, so a plain replacement would silently remove it and leave the program running as root. It is carried over from the file
	// that is replaced, or the change is refused.
	var final string
	var kept []string
	if p.Preserve != "" {
		// the job asks for it (Core's `preserve` parameter): the exact line, or the job fails here with preserve_unreadable and nothing changes
		var ok bool
		if final, kept, ok = preserveRequested(p.Preserve, p.Body, string(t.Data)); !ok {
			return fail(DetailPreserveBad)
		}
	} else {
		var ok bool
		if final, kept, ok = preservePrivilegeDrop(p.File, p.Body, string(t.Data)); !ok {
			return fail(DetailPrivilegeDrop)
		}
	}
	want := SumHex([]byte(final))
	rep.Preserved = kept

	rep.state(StApplying)
	backupName, err := e.backup(p.File, t.Data)
	if err != nil {
		return fail(DetailBackupFailed)
	}
	rep.Backup = backupName
	if err := writeAtomic(t.Path, []byte(final), t.Info.Mode().Perm(), t.Info); err != nil {
		// the rename did not happen, so the old file is intact; a half-written temp file was removed
		return fail(DetailWriteFailed)
	}
	if !e.restart(ctx, p.File, svc) {
		return e.rollback(ctx, rep, t, svc, DetailReloadFailed, maxOut)
	}

	rep.state(StVerifying)
	cur, rerr := e.reread(t.Path)
	if rerr != nil || SumHex(cur) != want {
		return e.rollback(ctx, rep, t, svc, DetailVerifyFailed, maxOut)
	}
	rep.Healthy = e.healthy(ctx, svc)
	if !rep.Healthy {
		return e.rollback(ctx, rep, t, svc, DetailUnhealthy, maxOut)
	}
	if err := e.saveApplied(p.File, appliedEntry{Revision: p.Revision, SHA256: want, At: e.now().Format("2006-01-02T15:04:05Z")}); err != nil {
		return e.rollback(ctx, rep, t, svc, DetailVerifyFailed, maxOut)
	}
	rep.state(StSuccessful)
	rep.OK, rep.Present, rep.FileSHA256 = true, true, want
	rep.EffectiveHash, _ = e.effective(p.File, want)
	return e.result(rep, maxOut)
}

func (e Engine) reread(path string) ([]byte, error) {
	fi, err := walkNoSymlink(path, !e.TrustAnyOwner)
	if err != nil {
		return nil, err
	}
	return readTarget(path, fi)
}

// rollback puts the backed-up bytes back (atomically, same mode and owner), restarts the service and reports what the file is now. It reports `failed`
// first (the apply did fail) and `rolled_back` only when the restored file reads back identical to the backup.
func (e Engine) rollback(ctx context.Context, rep *Report, t target, svc, detail string, maxOut int) remote.Result {
	rep.state(StFailed)
	rep.Detail = detail
	rep.Healthy = false
	// the restore must not depend on a context that is already over
	rctx := context.WithoutCancel(ctx)
	if err := writeAtomic(t.Path, t.Data, t.Info.Mode().Perm(), t.Info); err != nil {
		rep.Detail = DetailRollbackFail
		return e.result(rep, maxOut)
	}
	cur, err := e.reread(t.Path)
	if err != nil || SumHex(cur) != SumHex(t.Data) {
		rep.Detail = DetailRollbackFail
		return e.result(rep, maxOut)
	}
	_ = e.restart(rctx, rep.File, svc)
	rep.Healthy = e.healthy(rctx, svc)
	rep.RolledBack, rep.Present = true, true
	rep.FileSHA256 = SumHex(t.Data)
	rep.RestoredHash, _ = e.effective(rep.File, rep.FileSHA256)
	rep.state(StRolledBack)
	return e.result(rep, maxOut)
}

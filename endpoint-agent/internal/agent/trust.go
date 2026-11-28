package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"rivetit-agent/internal/store"
)

// EXEC-A1-4: the trust settings in state.json (the pinned job/update signing key, the device id jobs are bound to, the learned and revoked
// release keys and the rollover sequence) are what a job running as root/SYSTEM would rewrite to re-point the agent's trust. The running agent
// therefore pins them in memory when it adopts a state (start, enrolment, re-enrolment after dormancy) and when it changes them itself (a
// verified release-key rollover), and never adopts a different value read back from the file while it runs: jobs and signed configuration are
// verified with the in-memory Verifier key (as before), and self-update and rollovers are refused while the file disagrees (logged once per
// value; not recorded as a failed version). A restart adopts the file again: only a job identity that cannot write the root-owned state
// directory (the restricted context) protects it across restarts.

// trustPrint is a digest of the trust settings of st.
func trustPrint(st store.State) string {
	h := sha256.New()
	for _, f := range []string{st.SigningPublicKey, st.DeviceID, strings.Join(st.ReleaseKeys, ","), strings.Join(st.ReleaseRevoked, ","), strconv.Itoa(st.ReleaseRolloverSeq)} {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// pinTrust records st's trust settings as the ones this process uses.
func (a *Agent) pinTrust(st store.State) { a.trustPin.Store(trustPrint(st)) }

// trustIntact reports whether st carries the trust settings this process pinned. Nothing pinned yet (a process that has not adopted a state)
// pins st.
func (a *Agent) trustIntact(st store.State) bool {
	fp := trustPrint(st)
	pinned, _ := a.trustPin.Load().(string)
	if pinned == "" {
		a.trustPin.Store(fp)
		return true
	}
	if fp == pinned {
		return true
	}
	if prev, _ := a.trustWarned.Swap(fp).(string); prev != fp {
		a.log.Error("the trust settings in state.json (signing key, device id or release keys) were changed while the agent was running, and not by the agent; "+
			"they are not used: self-update and release key rollovers are refused until the agent restarts (check what changed state.json)", "state_dir", a.o.Store.Dir)
	}
	return false
}

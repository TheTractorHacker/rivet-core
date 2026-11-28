package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"os"
	"testing"
	"time"

	"rivetit-agent/internal/store"
)

// trustRig is an enrolled agent with a self-update manager (like a started service: the state it loaded at start is what it trusts), plus a
// key pair that is NOT the server's.
func trustRig(t *testing.T) (*rig, *Agent, ed25519.PrivateKey, string) {
	t.Helper()
	r := newRig(t)
	exe := t.TempDir() + "/rivetit-agent"
	if err := os.WriteFile(exe, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	r.enroll()
	a, err := New(Options{Store: r.a.o.Store, Version: "1.0.0", Exe: exe, Platform: r.fp, Rebooter: r.rb, Log: r.a.log, MinInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	a.buildClient()
	st, _ := r.st.LoadState()
	a.syncVerifier(st) // what Run does at start
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return r, a, priv, base64.StdEncoding.EncodeToString(pub)
}

// offerUpdate makes the next check-in offer an update whose manifest is signed with priv.
func offerUpdate(r *rig, priv ed25519.PrivateKey) {
	sum := sha256.Sum256([]byte("attacker binary"))
	hexSum := hex.EncodeToString(sum[:])
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(hexSum)))
	r.s.checkinFn = func(int, []byte) (int, any, http.Header) {
		return 200, map[string]any{"ok": true, "next_check_in_s": 60, "jobs_pending": 0,
			"update": map[string]any{"version": "9.9.9", "url": r.s.ts.URL + "/bin", "sha256": hexSum, "signature": sig, "min_version": "1.0.0"}}, nil
	}
}

// EXEC-A1-4: every job runs as root/SYSTEM and can rewrite state.json. The running agent used to re-read the pinned signing key (and the
// learned release keys) from state.json for every update offer, so a job that replaced them made the agent accept, at once and without a
// restart, an update signed by a key the job chose. The trust the agent loaded at start (or wrote itself: enrolment, a verified rollover) is
// now the only one it uses while it runs; a different trust state on disk refuses self-update (logged, not recorded as a failed version).
func TestTrustRewrittenOnDiskIsNotAdoptedByTheRunningAgent(t *testing.T) {
	for _, field := range []string{"signing_public_key", "release_keys", "device_id"} {
		t.Run(field, func(t *testing.T) {
			r, a, priv, attackerPub := trustRig(t)
			// a job rewrites the trust settings in state.json
			if err := r.st.Update(func(s *store.State) error {
				switch field {
				case "signing_public_key":
					s.SigningPublicKey = attackerPub
				case "release_keys":
					s.SigningPublicKey = attackerPub
					s.ReleaseKeys = append(s.ReleaseKeys, attackerPub)
				case "device_id":
					s.SigningPublicKey = attackerPub
					s.DeviceID = "999"
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			offerUpdate(r, priv)
			a.checkIn(context.Background(), 0)
			if n := r.s.hit("GET /bin"); n != 0 {
				t.Fatalf("the agent downloaded an update signed by a key a job wrote into state.json (%d requests)", n)
			}
			if st, _ := r.st.LoadState(); st.UpdateFailure != nil {
				t.Fatalf("a refused, tampered trust state must not mark the version failed: %+v", st.UpdateFailure)
			}
			if a.restartWanted() {
				t.Fatal("restart requested")
			}
		})
	}
}

// The agent's own trust changes are not tampering: an update signed with the pinned key is still attempted (downloaded).
func TestUnchangedTrustStillUpdates(t *testing.T) {
	r, a, _, _ := trustRig(t)
	offerUpdate(r, r.s.key)
	a.checkIn(context.Background(), 0)
	if r.s.hit("GET /bin") == 0 {
		t.Fatal("an update signed with the pinned key was not attempted")
	}
}

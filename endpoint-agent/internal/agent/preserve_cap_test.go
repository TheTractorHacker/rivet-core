package agent

import (
	"runtime"
	"testing"

	"rivetit-agent/internal/secconfig"
)

func TestPreserveCapabilityIsLinuxOnlyAndSetIsNotAnnounced(t *testing.T) {
	has := map[string]bool{}
	for _, c := range Capabilities() {
		has[c] = true
	}
	if !has[secconfig.CapApply] {
		t.Skip("the config jobs are not built into this agent")
	}
	if has[secconfig.CapPreserve] != (runtime.GOOS == "linux") {
		t.Fatalf("preserve announced=%v on %s", has[secconfig.CapPreserve], runtime.GOOS)
	}
	if has["securitycfg:set"] {
		t.Fatal("set is not implemented")
	}
}

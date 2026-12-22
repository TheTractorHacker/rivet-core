package secconfig

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The contract with the server (RivetCore Security, src/Security/Config/ConfigAgentJobs.php), both ways, through two files that both sides read:
// securitycfg_server_params.json (what the server builds; the PHP test checks the server still builds exactly that) and securitycfg_agent_reports.json
// (what the agent reports; written here, parsed by ConfigAgentJobs::parseReport in ConfigAgentContractTest.php). Regenerate the second with
// RIVET_UPDATE_VECTORS=1.

const vectorsDir = "../../testdata/vectors/"

func TestServerParamsAreWhatTheAgentAccepts(t *testing.T) {
	b, err := os.ReadFile(vectorsDir + "securitycfg_server_params.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Apply []struct {
			Body   string         `json:"body"`
			Params map[string]any `json:"params"`
		} `json:"apply"`
		Hash    []json.RawMessage `json:"hash"`
		Refused []struct {
			Mutation string         `json:"mutation"`
			Set      map[string]any `json:"set"`
			Drop     []string       `json:"drop"`
		} `json:"refused_apply"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Apply) < 2 || len(doc.Hash) < 2 || len(doc.Refused) == 0 {
		t.Fatal("the vector file is incomplete")
	}
	enc := func(m map[string]any) json.RawMessage { b, _ := json.Marshal(m); return b }
	for i, a := range doc.Apply {
		p, err := ParseApplyParams(enc(a.Params))
		if err != nil || p.Body != a.Body || SumHex([]byte(p.Body)) != p.SHA256 {
			t.Fatalf("apply %d: %v", i, err)
		}
		if err := ValidateBody(p.File, p.Body); err != nil {
			t.Errorf("apply %d: the agent refuses the body the server renders: %v", i, err)
		}
	}
	for i, h := range doc.Hash {
		if _, err := ParseHashParams(h); err != nil {
			t.Errorf("hash %d: %v", i, err)
		}
	}
	for _, r := range doc.Refused {
		m := map[string]any{}
		for k, v := range doc.Apply[0].Params {
			m[k] = v
		}
		for k, v := range r.Set {
			m[k] = v
		}
		for _, k := range r.Drop {
			delete(m, k)
		}
		if _, err := ParseApplyParams(enc(m)); err == nil {
			t.Errorf("%s: accepted", r.Mutation)
		}
	}
}

func TestSecconfigAgentReportsMatchTheVectorFile(t *testing.T) {
	h := strings.Repeat("ab", 32)
	h2 := strings.Repeat("cd", 32)
	reports := map[string]*Report{
		"apply_successful":  {OK: true, Provider: "clamav", File: "clamd.conf", OS: "linux", Revision: h, States: []string{StDownloading, StValidating, StApplying, StVerifying, StSuccessful}, EffectiveHash: h, FileSHA256: h, Present: true, Healthy: true, Backup: "clamd.conf.1"},
		"apply_rolled_back": {OK: false, Provider: "clamav", File: "clamd.conf", OS: "linux", Revision: h, States: []string{StDownloading, StValidating, StApplying, StVerifying, StFailed, StRolledBack}, EffectiveHash: h2, Present: true, RolledBack: true, RestoredHash: h2, Detail: DetailUnhealthy},
		"apply_invalid":     {OK: false, Provider: "clamav", File: "freshclam.conf", OS: "windows", Revision: h, States: []string{StDownloading, StValidating, StFailed}, Detail: DetailInvalidConfig},
		"hash_present":      {OK: true, Provider: "clamav", File: "freshclam.conf", OS: "windows", EffectiveHash: h2, FileSHA256: h2, Present: true, Healthy: true},
		"hash_absent":       {OK: true, Provider: "clamav", File: "clamd.conf", OS: "linux"},
	}
	for _, r := range reports {
		r.V, r.At = 1, "2026-12-16T10:00:00Z"
	}
	details := []string{DetailInvalidParams, DetailUnsupported, DetailOSMismatch, DetailProvider, DetailHashMismatch, DetailInvalidConfig, DetailNotInstalled, DetailUnsafePath, DetailNoStateDir, DetailBackupFailed, DetailWriteFailed, DetailReloadFailed, DetailUnhealthy, DetailVerifyFailed, DetailRollbackFail, DetailPrivilegeDrop, DetailPreserveBad}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{
		"about":        "What the endpoint agent reports for sec_config_apply and sec_config_hash, written by TestSecconfigAgentReportsMatchTheVectorFile and read by ConfigAgentContractTest.php. Regenerate with RIVET_UPDATE_VECTORS=1.",
		"capabilities": []string{CapApply, CapHash},
		"states":       []string{StDownloading, StValidating, StApplying, StVerifying, StSuccessful, StFailed, StRolledBack},
		"reports":      reports,
		"details":      details,
	}); err != nil {
		t.Fatal(err)
	}
	path := vectorsDir + "securitycfg_agent_reports.json"
	if os.Getenv("RIVET_UPDATE_VECTORS") != "" {
		if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")) // a checkout that converts line ends
	if !bytes.Equal(want, out.Bytes()) {
		t.Fatalf("what the agent reports changed: regenerate %s with RIVET_UPDATE_VECTORS=1 and check ConfigAgentContractTest.php", path)
	}
}

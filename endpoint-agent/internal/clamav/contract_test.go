//go:build !windows

package clamav

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// The contract with the server (RivetCore Security, src/Security/ClamAv). This test writes what the agent really sends (a scan with a confirmed finding,
// forged ones, a failed second run, a run out of time; a quarantine; every failure code) to testdata/vectors/clamav_agent_reports.json, and
// tests/Unit/Security/ClamAv/ClamAvAgentContractTest.php reads the same bytes through ScanResult::fromReport() and ClamAvProtocol. A change to what the
// agent sends fails here until the file is regenerated (RIVET_UPDATE_VECTORS=1) and then fails there if the server does not read it the same way.
// The other direction (what the server sends) is clamav_server_params.json: the PHP test checks the server builds exactly those parameters and the Go side
// (TestServerParamsAreAcceptedAndRefusedAsTheServerDoes) accepts and refuses the same ones.

const vectorsDir = "../../testdata/vectors/"

func marshalStable(t *testing.T, v any) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestClamavAgentReportsMatchTheVectorFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	root := t.TempDir()
	fix := func(s string) string { return strings.ReplaceAll(s, root, "/srv/scan") }
	file := func(name, content string) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	scan := func(r *reportRunner) map[string]any {
		t.Helper()
		e := engine(t, r, binDir(t, "clamscan"))
		res := e.Scan(context.Background(), raw(`{"paths":"`+root+`"}`), 1<<16)
		if !res.OK {
			t.Fatalf("%+v", res)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(fix(res.Output)), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	good, other := file("bad.exe", "EICAR"), file("other.exe", "OTHER")
	forged := root + "\n" + other
	list := func(paths ...string) string {
		var b strings.Builder
		for _, p := range paths {
			b.WriteString(p + ": Win.Test.EICAR FOUND\n")
		}
		return b.String()
	}
	type scenario struct {
		Report map[string]any `json:"report"`
		Expect map[string]any `json:"expect"`
	}
	scans := map[string]scenario{}

	scans["confirmed"] = scenario{scan(newReportRunner(list(good)+summaryFor(1), map[string]bool{good: true})),
		map[string]any{"confirmed": []string{"/srv/scan/bad.exe"}, "unproven": []string{}, "unverified": []string{}, "infected": 1, "ambiguous": false, "scanner": "clamscan", "verification": "complete"}}
	scans["forged_line_is_unverified"] = scenario{scan(newReportRunner(list(good)+root+" ERROR\n"+list(other)+summaryFor(1), map[string]bool{good: true})),
		map[string]any{"confirmed": []string{"/srv/scan/bad.exe"}, "unproven": []string{}, "unverified": []string{"/srv/scan/other.exe"}, "infected": 2, "ambiguous": true, "scanner": "clamscan", "verification": "partial"}}
	failed := newReportRunner(list(good)+summaryFor(1), nil)
	failed.failList = true
	scans["second_run_failed"] = scenario{scan(failed),
		map[string]any{"confirmed": []string{}, "unproven": []string{}, "unverified": []string{"/srv/scan/bad.exe"}, "infected": 1, "ambiguous": false, "scanner": "clamscan", "verification": "failed"}}
	scans["line_break_in_a_name"] = scenario{scan(newReportRunner(list(good, forged)+summaryFor(2), map[string]bool{good: true})),
		map[string]any{"confirmed": []string{"/srv/scan/bad.exe"}, "unproven": []string{}, "unverified": []string{"/srv/scan/other.exe"}, "infected": 2, "ambiguous": true, "scanner": "clamscan", "verification": "partial"}}
	clean := newReportRunner(summaryFor(0), nil)
	clean.noFirstHit = true
	scans["clean"] = scenario{scan(clean),
		map[string]any{"confirmed": []string{}, "unproven": []string{}, "unverified": []string{}, "infected": 0, "ambiguous": false, "scanner": "clamscan", "verification": ""}}

	testVerifyDeadline = func() time.Time { return time.Now().Add(2 * time.Second) }
	scans["time_ran_out"] = scenario{scan(newReportRunner(list(good)+summaryFor(1), map[string]bool{good: true})),
		map[string]any{"confirmed": []string{}, "unproven": []string{}, "unverified": []string{"/srv/scan/bad.exe"}, "infected": 1, "ambiguous": false, "scanner": "clamscan", "verification": "time_ran_out"}}
	testVerifyDeadline = nil

	// quarantine: one file moved, with its record
	e := qengine(t)
	q := file("move.exe", "EICAR")
	res := e.Quarantine(context.Background(), raw(`{"action":"quarantine","path":`+jq(q)+`,"sha256":"`+shaHex("EICAR")+`"}`), 1<<16)
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	var item map[string]any
	if err := json.Unmarshal([]byte(fix(res.Output)), &item); err != nil {
		t.Fatal(err)
	}
	it := item["item"].(map[string]any)
	it["id"] = strings.Repeat("ab", 16) // random in a real run
	if o, ok := it["owner"].(map[string]any); ok {
		o["uid"], o["gid"] = 0, 0
	}
	// a file with another hard link: the record says how many other names remain
	linked := file("linked.exe", "EICAR")
	if err := os.Link(linked, filepath.Join(root, "linked2.exe")); err != nil {
		t.Skip("no hard links here")
	}
	res = e.Quarantine(context.Background(), raw(`{"action":"quarantine","path":`+jq(linked)+`}`), 1<<16)
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	var item2 map[string]any
	if err := json.Unmarshal([]byte(fix(res.Output)), &item2); err != nil {
		t.Fatal(err)
	}
	it2 := item2["item"].(map[string]any)
	it2["id"] = strings.Repeat("cd", 16)
	if o, ok := it2["owner"].(map[string]any); ok {
		o["uid"], o["gid"] = 0, 0
	}

	// every failure code the agent can send (the server keeps `detail` only when it is lower-case letters, digits and underscores, at most 40)
	codes := map[string]bool{}
	for _, c := range []string{DetailInvalidParams, DetailUnsupported, DetailNotInstalled, DetailBusy, DetailScanError} {
		codes[c] = true
	}
	for _, err := range []error{errNotRegular, errExists, errTampered, errNoParent, errInside, errLinkInPath, errHardLinked, errHashMismatch, errChanged, errNotInfected, errScanUnavail, errPathNotClean, errVerifyFailure, errNoRelRename, errMisplacedFile, errPermsNotRestored, errRestoreStranded, os.ErrNotExist, os.ErrPermission} {
		codes[errCode(err)] = true
	}
	var details []string
	for c := range codes {
		details = append(details, c)
	}
	sort.Strings(details)

	doc := map[string]any{
		"about":        "What the endpoint agent sends for clamav_scan and clamav_quarantine, written by TestClamavAgentReportsMatchTheVectorFile and read by ClamAvAgentContractTest.php. Regenerate with RIVET_UPDATE_VECTORS=1.",
		"capabilities": []string{CapStatus, CapScan, CapQuarantine, CapSHA256, CapVerified},
		"scans":        scans,
		"quarantine": map[string]any{
			"moved":  map[string]any{"report": item, "expect": map[string]any{"id": it["id"], "original_path": "/srv/scan/move.exe", "sha256": shaHex("EICAR"), "hard_linked": 0}},
			"linked": map[string]any{"report": item2, "expect": map[string]any{"id": it2["id"], "original_path": "/srv/scan/linked.exe", "sha256": shaHex("EICAR"), "hard_linked": 1}},
		},
		"failure_details": details,
		// what a 0.9.3 agent adds to the reports (fixed examples): a list item in a restore that was not finished, and a delete that removed only the record
		"quarantine_extra": map[string]any{
			"list_with_state":    map[string]any{"v": 1, "ok": true, "action": "list", "items": []any{map[string]any{"id": strings.Repeat("ef", 16), "original_path": "/srv/scan/stuck.exe", "sha256": shaHex("EICAR"), "size": 5, "mode": 420, "quarantined_at": "2026-12-01T10:00:00Z", "state": "restore_incomplete"}}},
			"delete_record_only": map[string]any{"v": 1, "ok": true, "action": "delete", "note": "only the record was removed; the folder of the file is gone or was renamed, so the file may still exist elsewhere", "item": map[string]any{"id": strings.Repeat("ef", 16), "original_path": "/srv/scan/stuck.exe", "sha256": shaHex("EICAR"), "size": 5, "mode": 420, "quarantined_at": "2026-12-01T10:00:00Z", "state": "record_removed_only"}},
		},
	}
	got := marshalStable(t, doc)
	path := vectorsDir + "clamav_agent_reports.json"
	if os.Getenv("RIVET_UPDATE_VECTORS") != "" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(want, got) {
		t.Fatalf("what the agent sends changed: regenerate %s with RIVET_UPDATE_VECTORS=1 and check ClamAvAgentContractTest.php\n%s", path, got)
	}
	// no finding is ever confirmed and unverified at once, and every detail fits the server's rule
	re := regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	for _, d := range details {
		if !re.MatchString(d) {
			t.Errorf("detail %q does not fit the server's rule", d)
		}
	}
	for name, s := range scans {
		for _, f := range s.Report["findings"].([]any) {
			f := f.(map[string]any)
			if f["verified"] != nil && f["unverified"] != nil {
				t.Errorf("%s: %v is both", name, f)
			}
		}
	}
}

// What the server sends (clamav_server_params.json, whose bytes the PHP test checks against the server's own builders and validators): accepted
// and refused the same way here.
func TestServerParamsAreAcceptedAndRefusedAsTheServerDoes(t *testing.T) {
	b, err := os.ReadFile(vectorsDir + "clamav_server_params.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Scan struct {
			Accepted []json.RawMessage `json:"accepted"`
			Refused  []json.RawMessage `json:"refused"`
		} `json:"scan"`
		Quarantine struct {
			Accepted []json.RawMessage `json:"accepted"`
			Refused  []json.RawMessage `json:"refused"`
		} `json:"quarantine"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Scan.Accepted) == 0 || len(doc.Quarantine.Accepted) == 0 || len(doc.Scan.Refused) == 0 || len(doc.Quarantine.Refused) == 0 {
		t.Fatal("the vector file is empty")
	}
	for _, p := range doc.Scan.Accepted {
		if _, err := ParseScanParams(p); err != nil {
			t.Errorf("scan %s refused: %v", p, err)
		}
	}
	for _, p := range doc.Scan.Refused {
		if _, err := ParseScanParams(p); err == nil {
			t.Errorf("scan %s accepted", p)
		}
	}
	for _, p := range doc.Quarantine.Accepted {
		if _, err := ParseQuarantineParams(p); err != nil {
			t.Errorf("quarantine %s refused: %v", p, err)
		}
	}
	for _, p := range doc.Quarantine.Refused {
		if _, err := ParseQuarantineParams(p); err == nil {
			t.Errorf("quarantine %s accepted", p)
		}
	}
}

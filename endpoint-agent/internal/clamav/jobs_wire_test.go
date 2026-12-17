package clamav

import (
	"testing"

	"rivetit-agent/internal/jobs"
)

func TestWireNamesMatchTheExecutor(t *testing.T) {
	if jobs.TypeClamavStatus != JobStatus || jobs.TypeClamavScan != JobScan || jobs.TypeClamavQuarantine != JobQuarantine {
		t.Fatal("job type names differ between internal/jobs and internal/clamav")
	}
	for _, n := range []string{JobStatus, JobScan, JobQuarantine} {
		if !jobs.IsHandlerType(n) || !jobs.IsClamavType(n) || jobs.IsPatchType(n) {
			t.Errorf("%s is not dispatched as a handler job", n)
		}
	}
}

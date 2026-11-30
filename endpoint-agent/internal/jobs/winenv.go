package jobs

import "rivetit-agent/internal/childenv"

// buildWindowsEnv builds the environment of a job's child process on Windows from a lookup function (os.LookupEnv in production). The rules
// live in internal/childenv (shared with the remote tools, installers and package managers since EXEC-A1-5); this name stays for the tests
// that pin the first real Windows run's findings (docs/rmm/WINDOWS_VERIFICATION.md).
func buildWindowsEnv(lookup func(string) (string, bool)) []string {
	return childenv.For("windows", lookup, childenv.Options{})
}

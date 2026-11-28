package childenv

import (
	"strings"
	"testing"
)

func lookupOf(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if _, dup := m[k]; dup {
			m[k+"#dup"] = v
		}
		m[k] = v
	}
	return m
}

// agentEnv is what an agent's own environment can hold: its configuration, an enrollment token at install time, systemd's pointer to the
// state directory, cloud and proxy credentials set for the service.
var agentEnv = map[string]string{
	"PATH": "/home/admin/bin:/usr/bin", "HOME": "/root", "LANG": "en_US.UTF-8", "TZ": "Europe/Berlin", "TMPDIR": "/var/tmp",
	"RIVETIT_ENROLL_TOKEN": "rvte1.sel.secret", "RIVETIT_AGENT_STATE_DIR": "/var/lib/rivetit-agent", "STATE_DIRECTORY": "/var/lib/rivetit-agent",
	"AWS_SECRET_ACCESS_KEY": "aws-secret", "https_proxy": "http://user:pw@proxy:3128", "HTTP_PROXY": "http://user:pw@proxy:3128",
	"INVOCATION_ID": "abc", "NOTIFY_SOCKET": "/run/systemd/notify", "LD_PRELOAD": "/tmp/evil.so",
	"SystemRoot": `C:\Windows`, "COMPUTERNAME": "PC1", "ProgramData": `C:\ProgramData`, "PSModulePath": `C:\x`,
}

func TestUnixChildGetsOnlyTheAllowList(t *testing.T) {
	e := envMap(For("linux", lookupOf(agentEnv), Options{}))
	if e["PATH"] != UnixPath {
		t.Errorf("PATH %q", e["PATH"])
	}
	for _, k := range []string{"HOME", "LANG", "TZ", "TMPDIR"} {
		if e[k] != agentEnv[k] {
			t.Errorf("%s not passed: %q", k, e[k])
		}
	}
	for _, k := range []string{"RIVETIT_ENROLL_TOKEN", "RIVETIT_AGENT_STATE_DIR", "STATE_DIRECTORY", "AWS_SECRET_ACCESS_KEY", "https_proxy", "HTTP_PROXY",
		"INVOCATION_ID", "NOTIFY_SOCKET", "LD_PRELOAD", "SystemRoot", "COMPUTERNAME"} {
		if _, ok := e[k]; ok {
			t.Errorf("%s leaked to a child", k)
		}
	}
	n := envMap(For("linux", lookupOf(agentEnv), Options{Proxy: true}))
	if n["https_proxy"] != agentEnv["https_proxy"] || n["HTTP_PROXY"] != agentEnv["HTTP_PROXY"] {
		t.Errorf("proxy not passed to a network child: %v", n)
	}
	if _, ok := n["AWS_SECRET_ACCESS_KEY"]; ok {
		t.Error("a network child got more than the proxy variables")
	}
	for k := range e {
		if strings.HasSuffix(k, "#dup") {
			t.Errorf("duplicate %s", k)
		}
	}
}

func TestWindowsChildGetsOnlyTheAllowList(t *testing.T) {
	e := envMap(For("windows", lookupOf(agentEnv), Options{}))
	if e["SystemRoot"] != `C:\Windows` || e["COMPUTERNAME"] != "PC1" || e["PATHEXT"] != DefaultPathExt || !strings.HasPrefix(e["PATH"], `C:\Windows\System32;`) {
		t.Errorf("%v", e)
	}
	for _, k := range []string{"RIVETIT_ENROLL_TOKEN", "RIVETIT_AGENT_STATE_DIR", "AWS_SECRET_ACCESS_KEY", "https_proxy", "HOME", "LD_PRELOAD"} {
		if _, ok := e[k]; ok {
			t.Errorf("%s leaked to a Windows child", k)
		}
	}
	if n := envMap(For("windows", lookupOf(agentEnv), Options{Proxy: true})); n["https_proxy"] == "" {
		t.Error("proxy not passed to a Windows network child")
	}
}

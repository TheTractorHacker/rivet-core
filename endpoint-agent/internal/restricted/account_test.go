package restricted

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const basePasswd = "root:x:0:0:root:/root:/bin/bash\n" +
	"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
	"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"

const baseGroup = "root:x:0:\n" + "sudo:x:27:alice\n" + "alice:x:1000:\n"

func files(passwd, group, shadow string, sudoers map[string]string) accountFiles {
	f := accountFiles{Passwd: []byte(passwd), Group: []byte(group), Shadow: []byte(shadow), HaveShadow: shadow != "", Sudoers: map[string][]byte{}}
	for k, v := range sudoers {
		f.Sudoers[k] = []byte(v)
	}
	return f
}

// EXEC-B1-1: the account the agent creates (useradd --system --user-group, nologin, locked) is accepted as it is.
func TestTheAccountUseraddCreatesIsSound(t *testing.T) {
	f := files(basePasswd+"rivet-restricted:x:998:998:RivetIT restricted jobs:/var/lib/rivet-restricted:/usr/sbin/nologin\n",
		baseGroup+"rivet-restricted:x:998:\n",
		"root:*:19000:0:99999:7:::\nrivet-restricted:!:20000::::::\n",
		map[string]string{"/etc/sudoers": "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n"})
	a, fixes, err := checkAccount("rivet-restricted", f)
	if err != nil || len(fixes) != 0 {
		t.Fatalf("%v %v", fixes, err)
	}
	if a.UID != 998 || a.GID != 998 || a.Shell != "/usr/sbin/nologin" {
		t.Fatalf("%+v", a)
	}
}

func TestAMissingAccountIsReportedAsMissing(t *testing.T) {
	if _, _, err := checkAccount("rivet-restricted", files(basePasswd, baseGroup, "", nil)); !errors.Is(err, errNoAccount) {
		t.Fatalf("%v", err)
	}
}

// EXEC-B1-1: an account that is (or shares) root, shares a uid, has another primary group, or has sudo rules is never used and never edited.
func TestAnUnsafeAccountIsRefused(t *testing.T) {
	ok := "rivet-restricted:x:998:998::/var/lib/rivet-restricted:/usr/sbin/nologin\n"
	grp := baseGroup + "rivet-restricted:x:998:\n"
	shadow := "rivet-restricted:!:20000::::::\n"
	cases := map[string]accountFiles{
		"uid 0":             files(basePasswd+"rivet-restricted:x:0:998::/:/usr/sbin/nologin\n", grp, shadow, nil),
		"gid 0":             files(basePasswd+"rivet-restricted:x:998:0::/:/usr/sbin/nologin\n", grp, shadow, nil),
		"shared uid":        files(basePasswd+"rivet-restricted:x:1000:998::/:/usr/sbin/nologin\n", grp, shadow, nil),
		"two entries":       files(basePasswd+ok+ok, grp, shadow, nil),
		"primary is sudo":   files(basePasswd+"rivet-restricted:x:998:27::/:/usr/sbin/nologin\n", grp, shadow, nil),
		"no primary group":  files(basePasswd+ok, baseGroup, shadow, nil),
		"named in sudoers":  files(basePasswd+ok, grp, shadow, map[string]string{"/etc/sudoers.d/90-x": "rivet-restricted ALL=(ALL) NOPASSWD: ALL\n"}),
		"group in sudoers":  files(basePasswd+ok, grp, shadow, map[string]string{"/etc/sudoers": "%rivet-restricted ALL=(ALL) ALL\n"}),
		"uid in sudoers":    files(basePasswd+ok, grp, shadow, map[string]string{"/etc/sudoers": "#998 ALL=(ALL) ALL\n"}),
		"gid in sudoers":    files(basePasswd+ok, grp, shadow, map[string]string{"/etc/sudoers": "%#998 ALL=(ALL) ALL\n"}),
		"in a runas list":   files(basePasswd+ok, grp, shadow, map[string]string{"/etc/sudoers": "alice ALL=(rivet-restricted,root) ALL\n"}),
		"user alias member": files(basePasswd+ok, grp, shadow, map[string]string{"/etc/sudoers": "User_Alias OPS = alice, rivet-restricted\n"}),
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := checkAccount("rivet-restricted", f); err == nil || errors.Is(err, errNoAccount) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}

// Comments and other accounts' rules do not count; a name that only contains the account's name is another account.
func TestSudoersMatchingIsByWord(t *testing.T) {
	ok := "rivet-restricted:x:998:998::/var/lib/rivet-restricted:/usr/sbin/nologin\n"
	grp := baseGroup + "rivet-restricted:x:998:\n"
	for _, s := range []string{
		"# rivet-restricted must never be here\n",
		"rivet-restricted2 ALL=(ALL) ALL\n",
		"xrivet-restricted ALL=(ALL) ALL\n",
		"#9980 ALL=(ALL) ALL\n",
		"Defaults env_reset\n",
	} {
		if _, _, err := checkAccount("rivet-restricted", files(basePasswd+ok, grp, "rivet-restricted:!:1::::::\n", map[string]string{"/etc/sudoers": s})); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// EXEC-B1-1: what the agent may repair on its own account: a login shell, a usable or empty password, membership of other groups.
func TestRepairableProblemsAreListed(t *testing.T) {
	cases := []struct {
		name, passwd, group, shadow string
		want                        []fix
	}{
		{"login shell", "rivet-restricted:x:998:998::/:/bin/bash\n", "rivet-restricted:x:998:\n", "rivet-restricted:!:1::::::\n", []fix{fixShell}},
		{"password set", "rivet-restricted:x:998:998::/:/usr/sbin/nologin\n", "rivet-restricted:x:998:\n", "rivet-restricted:$6$salt$hash:1::::::\n", []fix{fixLock}},
		{"empty password", "rivet-restricted:x:998:998::/:/usr/sbin/nologin\n", "rivet-restricted:x:998:\n", "rivet-restricted::1::::::\n", []fix{fixLock}},
		{"empty password in passwd", "rivet-restricted::998:998::/:/usr/sbin/nologin\n", "rivet-restricted:x:998:\n", "", []fix{fixLock}},
		{"supplementary groups", "rivet-restricted:x:998:998::/:/bin/false\n", "rivet-restricted:x:998:\nadm:x:4:rivet-restricted\ndocker:x:999:bob,rivet-restricted\n", "rivet-restricted:*:1::::::\n", []fix{fixGroups}},
		{"all three", "rivet-restricted:x:998:998::/:/bin/sh\n", "rivet-restricted:x:998:\nwheel:x:10:rivet-restricted\n", "rivet-restricted:$y$j9T$x:1::::::\n", []fix{fixGroups, fixShell, fixLock}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, fixes, err := checkAccount("rivet-restricted", files(basePasswd+c.passwd, baseGroup+c.group, c.shadow, nil))
			if err != nil || !reflect.DeepEqual(fixes, c.want) {
				t.Fatalf("got %v %v, want %v", fixes, err, c.want)
			}
		})
	}
}

func TestLockedPasswordFields(t *testing.T) {
	for pw, want := range map[string]bool{"!": true, "!!": true, "*": true, "!*": true, "!$6$a$b": true, "": false, "$6$a$b": false, "x": false} {
		if locked(pw) != want {
			t.Errorf("%q: %v", pw, !want)
		}
	}
	for sh, want := range map[string]bool{"/usr/sbin/nologin": true, "/sbin/nologin": true, "/bin/false": true, "/bin/bash": false, "": false, "/bin/sh": false} {
		if noLoginShell(sh) != want {
			t.Errorf("%q: %v", sh, !want)
		}
	}
}

func TestParsersSkipJunk(t *testing.T) {
	p := parsePasswd([]byte("# comment\n+nis\n\nbad\nx:y:notanumber:1:::\nok:x:5:6::/h:/s\n"))
	if len(p) != 1 || p[0].name != "ok" || p[0].uid != 5 || p[0].gid != 6 {
		t.Fatalf("%+v", p)
	}
	g := parseGroup([]byte("g:x:7:a, b ,,c\nbad\n"))
	if len(g) != 1 || strings.Join(g[0].members, "|") != "a|b|c" {
		t.Fatalf("%+v", g)
	}
}

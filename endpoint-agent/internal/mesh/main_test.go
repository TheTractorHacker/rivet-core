package mesh

import (
	"os"
	"testing"
)

// The tests put fake Mesh agents in a temporary directory that is not root-owned: the ownership check of the real file system is relaxed here and tested directly
// in trust_unix_test.go.
//
// The stub installer learns where to "install" from MESH_TEST_DIR / MESH_TEST_NOINSTALL: the installer's environment is an allow-list
// (EXEC-A1-5), so exactly those two test variables are added to it here, nothing else.
func TestMain(m *testing.M) {
	trustCheck = func(string) bool { return true }
	base := installerEnv
	installerEnv = func() []string {
		env := base()
		for _, k := range []string{"MESH_TEST_DIR", "MESH_TEST_NOINSTALL"} {
			if v, ok := os.LookupEnv(k); ok {
				env = append(env, k+"="+v)
			}
		}
		return env
	}
	os.Exit(m.Run())
}

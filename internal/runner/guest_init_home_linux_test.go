//go:build linux

package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPasswdHome(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwd")
	data := "root:x:0:0:root:/root:/bin/sh\nnode:x:1000:1000::/home/node:/bin/sh\nbad:x:a:1::/h:/bin/sh\n"
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	home, uid, gid, err := passwdHome(p, "node")
	if err != nil || home != "/home/node" || uid != 1000 || gid != 1000 {
		t.Fatalf("node: %q %d %d %v", home, uid, gid, err)
	}
	for _, u := range []string{"bad", "missing"} {
		if _, _, _, err := passwdHome(p, u); err == nil {
			t.Errorf("%s: no error", u)
		}
	}
	if w := bindHomeMounts("missing", ".claude", p, "/nonexistent"); len(w) != 1 || !strings.Contains(w[0], "not found") {
		t.Errorf("unknown user warnings %v", w)
	}
	if w := bindHomeMounts("node", "../etc", p, "/nonexistent"); len(w) != 1 || !strings.Contains(w[0], "invalid home mount path") {
		t.Errorf("escaping rel warnings %v", w)
	}
}

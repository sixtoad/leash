package runner

import "testing"

func TestChooseCgroupfsBox(t *testing.T) {
	cases := []struct {
		name               string
		override           string
		systemd            bool
		euid               int
		cgroupfsOK         bool
		wantCgroupfs, want bool
	}{
		{"systemd host", "", true, 0, true, false, true},
		{"systemd host rootless", "", true, 1000, false, false, true},
		{"no systemd, root, cgroup2", "", false, 0, true, true, true},
		{"no systemd, rootless", "", false, 1000, true, true, false},
		{"no systemd, read-only cgroup2", "", false, 0, false, true, false},
		{"forced cgroupfs on systemd host", "cgroupfs", true, 0, true, true, true},
		{"forced cgroupfs rootless", "cgroupfs", true, 1000, true, true, false},
		{"forced systemd without systemd", "systemd", false, 0, true, false, false},
		{"override is case-insensitive", " CGROUPFS ", true, 0, true, true, true},
		{"unknown override falls back", "bogus", true, 0, true, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := chooseCgroupfsBox(c.override, c.systemd, c.euid, c.cgroupfsOK)
			if got != c.wantCgroupfs || ok != c.want {
				t.Fatalf("chooseCgroupfsBox = (%v, %v), want (%v, %v)", got, ok, c.wantCgroupfs, c.want)
			}
		})
	}
}

func TestIsCgroupfsBoxPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/sys/fs/cgroup/leash-native-work-123":         true,
		"/sys/fs/cgroup":                               false,
		"/sys/fs/cgroup/init.scope":                    false,
		"/sys/fs/cgroup/a/leash-native-x":              false,
		"/sys/fs/cgroup/leash-native-x/../init.scope":  false,
		"/sys/fs/cgroup/leash-native-x/":               false,
		"/tmp/leash-native-x":                          false,
		"sys/fs/cgroup/leash-native-x":                 false,
		"/sys/fs/cgroup/../../etc/leash-native-passwd": false,
	} {
		if got := isCgroupfsBoxPath(p); got != want {
			t.Errorf("isCgroupfsBoxPath(%q) = %v, want %v", p, got, want)
		}
	}
	if err := createCgroupfsBox("/sys/fs/cgroup/init.scope"); err == nil {
		t.Fatal("createCgroupfsBox accepted a non-box cgroup")
	}
	if err := removeCgroupfsBox("/sys/fs/cgroup", 0); err == nil {
		t.Fatal("removeCgroupfsBox accepted the cgroup root")
	}
}

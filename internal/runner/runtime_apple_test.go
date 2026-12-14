package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppleRunArgs(t *testing.T) {
	s := &appleSession{
		kernel: "/k/vmlinux", workDir: "/Users/me/proj", name: "leash-apple-1",
		user: appleGuestUser, env: []string{"FOO=bar"}, command: []string{"claude", "--yes"},
	}
	got := strings.Join(s.runArgs("localhost/leash-apple-run:abc", "/stage/runs/run-1"), " ")
	for _, want := range []string{
		"run --rm --name leash-apple-1 -i ",
		"--kernel /k/vmlinux --kernel-arg " + appleLSMArg,
		"--cap-add ALL",
		"--mount type=bind,source=/stage/runs/run-1,target=/leash-run,readonly",
		"-v /Users/me/proj:/Users/me/proj -w /Users/me/proj",
		"-e FOO=bar",
		"localhost/leash-apple-run:abc /opt/leash/bin/leash --guest-init -- --runtime native --user leash-agent --policy /leash-run/policy.cedar --listen  -I -- claude --yes", // no UI: --listen ""
	} {
		if !strings.Contains(got, want) {
			t.Errorf("run args missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, " -t ") {
		t.Errorf("non-tty session asked for a tty: %s", got)
	}
	s.tty = true
	got = strings.Join(s.runArgs("img", "/r"), " ")
	if !strings.Contains(got, " -i -t ") || strings.Contains(got, " -I ") {
		t.Errorf("tty session args wrong: %s", got)
	}
}

func TestAppleDerivedContainerfile(t *testing.T) {
	cf := appleDerivedContainerfile("localhost/leash-guest-toolbox:x", "docker.io/library/node:22")
	for _, want := range []string{
		"FROM localhost/leash-guest-toolbox:x AS toolbox\nFROM docker.io/library/node:22\nUSER root\n",
		"COPY --from=toolbox /opt/leash /opt/leash",
		"COPY leash /opt/leash/bin/leash",
		"leash-agent:x:1000:1000",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("Containerfile missing %q:\n%s", want, cf)
		}
	}
}

func TestResolveAppleKernel(t *testing.T) {
	stage := t.TempDir()
	if _, err := resolveAppleKernel(stage, ""); err == nil || !strings.Contains(err.Error(), "build-kernel.sh") {
		t.Fatalf("missing kernel: err = %v", err)
	}
	dir := filepath.Join(stage, "kernels")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"6.12.1", "6.18.56"} {
		if err := os.WriteFile(filepath.Join(dir, "vmlinux-"+v+"-leash"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := resolveAppleKernel(stage, "")
	if err != nil || filepath.Base(got) != "vmlinux-6.18.56-leash" {
		t.Fatalf("resolveAppleKernel = %q, %v", got, err)
	}
	if _, err := resolveAppleKernel(stage, filepath.Join(stage, "nope")); err == nil {
		t.Fatal("explicit missing kernel accepted")
	}
}

func TestAppleShareHint(t *testing.T) {
	if appleShareHint("some other failure", "/p") != "" {
		t.Fatal("hint for an unrelated failure")
	}
	h := appleShareHint(`Error Domain=VZErrorDomain Code=2 "A directory sharing device configuration is invalid."`, "/Volumes/x/proj")
	if !strings.Contains(h, "/Volumes/x/proj") || !strings.Contains(h, "container-runtime-linux") {
		t.Fatalf("hint = %q", h)
	}
}

func TestTailBuffer(t *testing.T) {
	b := &tailBuffer{max: 4}
	_, _ = b.Write([]byte("abc"))
	_, _ = b.Write([]byte("defg"))
	if b.String() != "defg" {
		t.Fatalf("tail = %q", b.String())
	}
}

func TestInstallAppleKernelCopiesOnceAndReplacesChanged(t *testing.T) {
	src := filepath.Join(t.TempDir(), "vmlinux-6.18.56-leash")
	if err := os.WriteFile(src, []byte("kernel-a"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "kernels")
	got, err := installAppleKernel(src, dir)
	if err != nil || got != filepath.Join(dir, "vmlinux-6.18.56-leash") {
		t.Fatalf("install = %q, %v", got, err)
	}
	fi1, _ := os.Stat(got)
	if _, err := installAppleKernel(src, dir); err != nil {
		t.Fatal(err)
	}
	if fi2, _ := os.Stat(got); !fi2.ModTime().Equal(fi1.ModTime()) {
		t.Fatal("identical kernel was copied again")
	}
	if err := os.WriteFile(src, []byte("kernel-b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := installAppleKernel(src, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(got); string(b) != "kernel-b" {
		t.Fatalf("changed kernel not replaced: %q", b)
	}
}

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A rotation leaves one small change on a branch of the registry's repository,
// and nothing else moves.
func TestRecordPush(t *testing.T) {
	l, _ := newGitLabLab(t, "1d")
	dir := t.TempDir()
	remote, work := filepath.Join(dir, "remote.git"), filepath.Join(dir, "work")
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "--bare", "-b", "trunk", remote)
	git("-C", remote, "config", "receive.advertisePushOptions", "true")
	hook := "#!/bin/sh\ni=0; while [ $i -lt ${GIT_PUSH_OPTION_COUNT:-0} ]; do eval echo \\$GIT_PUSH_OPTION_$i >> " + dir + "/options; i=$((i+1)); done\necho 'https://git.example/team/repo/-/merge_requests/7'\n"
	if err := os.WriteFile(filepath.Join(remote, "hooks", "pre-receive"), []byte(hook), 0o700); err != nil {
		t.Fatal(err)
	}
	git("clone", "-q", remote, work)
	git("-C", work, "config", "user.email", "bot@lab.example")
	git("-C", work, "config", "user.name", "bot")
	if err := os.MkdirAll(filepath.Join(work, "secrets"), 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(l.reg)
	l.reg = filepath.Join(work, "secrets", "registry.yaml")
	if err := os.WriteFile(l.reg, append([]byte("# made by hand\n"), b...), 0o644); err != nil {
		t.Fatal(err)
	}
	git("-C", work, "checkout", "-q", "-b", "trunk")
	git("-C", work, "add", ".")
	git("-C", work, "commit", "-q", "-m", "registry")
	git("-C", work, "push", "-q", "origin", "trunk")

	l.molt("", ExitOK, "nothing to record", "record", "bot", "--push", "origin")
	old := l.inUse()
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	fresh := l.inUse()
	if err := os.WriteFile(filepath.Join(work, "half-done"), []byte("somebody's work\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("-C", work, "add", "half-done")
	before := git("-C", work, "status", "--porcelain", "--branch")

	out := l.molt("", ExitOK, "https://git.example/team/repo/-/merge_requests/7", "record", "bot", "--push", "origin", "--merge-request")
	if !strings.Contains(out, want12(fresh.Value)) {
		t.Fatalf("shows no diff\n%s", out)
	}
	if after := git("-C", work, "status", "--porcelain", "--branch"); after != before {
		t.Fatalf("the working copy changed:\n%s", after)
	}
	branch := git("-C", remote, "for-each-ref", "--format=%(refname:short)", "refs/heads/molt")
	stat := git("-C", remote, "diff", "--numstat", "trunk", branch)
	if fields := strings.Fields(stat); len(fields) != 3 || fields[0] != "3" || fields[1] != "2" || fields[2] != "secrets/registry.yaml" {
		t.Fatalf("not one small change: %q", stat) // a new line for the date, two changed ones
	}
	patch := git("-C", remote, "log", "-p", "-1", branch)
	l.noValue("the commit", patch)
	if !strings.Contains(patch, want12(old.Value)) || !strings.Contains(patch, want12(fresh.Value)) {
		t.Fatal("the commit lacks the fingerprints")
	}
	opts, _ := os.ReadFile(filepath.Join(dir, "options"))
	for _, w := range []string{"merge_request.create\n", "merge_request.target=trunk\n", "merge_request.title=molt: bot is now"} {
		if !bytes.Contains(opts, []byte(w)) {
			t.Errorf("push options lack %q", w)
		}
	}
	l.molt("", ExitOK, "already pushed", "record", "bot", "--push", "origin", "--merge-request")

	// Merged, then gone back: the change back is a branch of its own.
	git("-C", remote, "update-ref", "refs/heads/trunk", branch)
	git("-C", work, "pull", "-q", "origin", "trunk")
	l.molt("", ExitOK, "rolled_back", "rollback", "bot")
	l.molt("", ExitOK, "-back", "record", "bot", "--push", "origin")
	l.molt("", ExitUsage, "need --push", "record", "bot", "--merge-request")
}

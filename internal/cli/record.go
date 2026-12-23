package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jfryman/molt/internal/regedit"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/internal/wire"
)

// recordChange is what the last run of a credential changed and the registry
// does not say yet.
func recordChange(c *registry.Credential, r *rotation.Run) (regedit.Change, bool) {
	if c == nil || r == nil || r.NewFP == "" {
		return regedit.Change{}, false
	}
	cur := c.Fingerprint.Current
	if r.State == rotation.RolledBack {
		if cur != r.NewFP {
			return regedit.Change{}, false
		}
		// It was recorded, and then the run went back.
		return regedit.Change{Current: r.OldFP, Previous: r.NewFP, ProviderID: r.OldProviderID, LastRotated: r.PrevRotated}, true
	}
	// Another value than the run began with: somebody recorded a later change.
	if r.KeptAt.IsZero() || cur != r.OldFP && cur != "" && cur != "unknown" && cur != "unreadable" {
		return regedit.Change{}, false
	}
	return regedit.Change{Current: r.NewFP, Previous: r.OldFP, ProviderID: r.NewProviderID, LastRotated: r.KeptAt}, true
}

// cmdRecord brings the registry up to date after a rotation.
func cmdRecord(args []string, env Env) int {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	regPath := fs.String("registry", "", "registry file")
	write := fs.Bool("write", false, "change the file")
	remote := fs.String("push", "", "push the change to this git remote, on a branch of its own")
	base := fs.String("base", "", "with --push: the branch to change (default: the remote's default branch)")
	mr := fs.Bool("merge-request", false, "with --push: ask GitLab to open a merge request")
	ids, ok := parseMixed(fs, args, env)
	if !ok {
		return ExitUsage
	}
	say := func(code int, format string, a ...any) int {
		fmt.Fprintf(env.Stderr, "molt record: "+format+"\n", a...)
		return code
	}
	switch {
	case *regPath == "":
		return say(ExitUsage, "--registry is required")
	case len(ids) != 1:
		return say(ExitUsage, "want one credential id")
	case *write && *remote != "":
		return say(ExitUsage, "use --write or --push, not both")
	case *remote == "" && (*base != "" || *mr):
		return say(ExitUsage, "--base and --merge-request need --push")
	}
	src, err := os.ReadFile(*regPath)
	if err != nil {
		return say(ExitError, "%v", err)
	}
	reg, err := registry.Parse(src)
	if err != nil {
		return say(ExitError, "%v", err)
	}
	if ids, err = knownIDs(reg, ids); err != nil {
		return say(ExitUsage, "%v", err)
	}
	id := ids[0]
	p, err := wire.Build(reg, nil)
	if err != nil {
		return say(ExitError, "%v", err)
	}
	defer closeWithin(env.Ctx, p)
	runs, err := openState(reg, p, env)
	if err == nil && runs == nil {
		err = errors.New("the registry has no state: block")
	}
	if err != nil {
		return say(ExitError, "%v", err)
	}
	rec, err := runs.Peek(env.Ctx, id)
	if err != nil {
		return say(ExitError, "reading the run: %v", err)
	}
	if *remote != "" {
		g := git{ctx: env.Ctx, dir: filepath.Dir(*regPath)}
		msg, err := g.propose(*regPath, *remote, *base, id, rec.Run, *mr)
		if err != nil {
			return say(ExitError, "%v", err)
		}
		fmt.Fprintln(env.Stdout, msg)
		return ExitOK
	}
	ch, any := recordChange(reg.Credentials[id], rec.Run)
	if !any {
		fmt.Fprintf(env.Stdout, "%s: nothing to record\n", id)
		return ExitOK
	}
	out, err := regedit.Apply(src, id, ch)
	if err != nil {
		return say(ExitError, "%v", err)
	}
	fmt.Fprint(env.Stdout, regedit.Diff(filepath.Base(*regPath), src, out))
	if *write {
		if err := replaceFile(*regPath, out); err != nil {
			return say(ExitError, "%v", err)
		}
	}
	return ExitOK
}

// replaceFile writes a file next to the old one and renames it over that.
func replaceFile(path string, b []byte) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".molt-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Chmod(st.Mode().Perm()), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

type git struct {
	ctx context.Context
	dir string
	env []string
}

func (g git) run(stdin []byte, args ...string) (stdout, stderr string, err error) {
	cmd := exec.CommandContext(g.ctx, "git", append([]string{"-C", g.dir}, args...)...)
	cmd.Env = append(append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C"), g.env...)
	cmd.Stdin = bytes.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err = cmd.Run(); err != nil {
		err = fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(e.String()))
	}
	return o.String(), e.String(), err
}

// propose pushes one commit that changes the registry on top of the base
// branch. The working tree, the index and the local branches stay untouched.
func (g git) propose(file, remote, base, id string, r *rotation.Run, mr bool) (string, error) {
	one := func(args ...string) (string, error) {
		out, _, err := g.run(nil, args...)
		return strings.TrimSpace(out), err
	}
	if strings.HasPrefix(remote, "-") || strings.HasPrefix(base, "-") {
		return "", errors.New("bad remote or branch name")
	}
	prefix, err := one("rev-parse", "--show-prefix")
	if err != nil {
		return "", err
	}
	path := prefix + filepath.Base(file)
	if base == "" {
		head, err := one("ls-remote", "--symref", "--", remote, "HEAD")
		if err != nil {
			return "", err
		}
		rest, _ := strings.CutPrefix(head, "ref: refs/heads/")
		if base, _, _ = strings.Cut(rest, "\t"); base == "" || rest == head {
			return "", errors.New("cannot tell the remote's default branch; use --base")
		}
	}
	fetch := func(branch string) (string, error) {
		if _, err := one("fetch", "--quiet", "--no-tags", "--", remote, "refs/heads/"+branch); err != nil {
			return "", err
		}
		return one("rev-parse", "FETCH_HEAD")
	}
	tip, err := fetch(base)
	if err != nil {
		return "", err
	}
	src, _, err := g.run(nil, "show", tip+":"+path)
	if err != nil {
		return "", err
	}
	reg, err := registry.Parse([]byte(src))
	if err != nil {
		return "", fmt.Errorf("%s on %s: %w", path, base, err)
	}
	ch, any := recordChange(reg.Credentials[id], r)
	if !any {
		return id + ": nothing to record on " + base, nil
	}
	out, err := regedit.Apply([]byte(src), id, ch)
	if err != nil {
		return "", err
	}
	diff := regedit.Diff(path, []byte(src), out)

	branch := fmt.Sprintf("molt/%s-%.8s", id, r.ID)
	if r.State == rotation.RolledBack {
		branch += "-back"
	}
	if have, err := one("ls-remote", "--", remote, "refs/heads/"+branch); err != nil {
		return "", err
	} else if have != "" {
		old, err := fetch(branch)
		if err != nil {
			return "", err
		}
		if there, _, err := g.run(nil, "show", old+":"+path); err != nil || there != string(out) {
			return "", fmt.Errorf("branch %s is already there with another content; look at it, and delete it to try again", branch)
		}
		return diff + "already pushed as " + branch, nil
	}

	entry, err := one("ls-tree", "--full-tree", tip, "--", path)
	if err != nil {
		return "", err
	}
	mode, _, _ := strings.Cut(entry, " ")
	blob, _, err := g.run(out, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "molt-index-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	g.env = []string{"GIT_INDEX_FILE=" + filepath.Join(tmp, "index")}
	if _, err := one("read-tree", tip); err != nil {
		return "", err
	}
	if _, err := one("update-index", "--cacheinfo", mode+","+strings.TrimSpace(blob)+","+path); err != nil {
		return "", err
	}
	tree, err := one("write-tree")
	if err != nil {
		return "", err
	}
	title := fmt.Sprintf("molt: %s is now %s (was %s)", id, ch.Current, ch.Previous)
	commit, err := one("commit-tree", tree, "-p", tip, "-m", title, "-m", "Run "+r.ID+", "+string(r.State)+". Fingerprints only, no values.")
	if err != nil {
		return "", err
	}
	args := []string{"push", "--quiet"}
	if mr {
		args = append(args, "-o", "merge_request.create", "-o", "merge_request.target="+base, "-o", "merge_request.title="+title)
	}
	_, said, err := g.run(nil, append(args, "--", remote, commit+":refs/heads/"+branch)...)
	if err != nil {
		return "", err
	}
	msg := diff + "pushed as " + branch
	for _, l := range strings.Split(said, "\n") { // GitLab and GitHub answer with a link
		if l = strings.TrimSpace(strings.TrimPrefix(l, "remote:")); strings.HasPrefix(l, "https://") {
			msg += "\n" + l
		}
	}
	return msg, nil
}

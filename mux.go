package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	fzf "github.com/junegunn/fzf/src"
)

// WT_MULTIPLEXER picks the terminal multiplexer worktrees open in, by name, or auto (the default): the first
// of multiplexers that wt runs inside, and tmux otherwise. Only commands that open a worktree resolve it, so
// listing, deletion and the fzf helpers need no multiplexer.

// A multiplexer opens worktrees in sessions of its own.
type multiplexer struct {
	name  string // its WT_MULTIPLEXER value
	title string // its name in messages
	// inside tells whether wt runs in one of its sessions, for auto to pick it; nil when only picked by name.
	inside func() bool
	// check tells whether it can open a worktree now, before wt changes anything, reporting why not.
	check func() error
	// open opens the worktree at path, on branch: with a shell, or with command when it isn't empty. Its
	// errors are reported with the worktree's path, unless it has reported them itself (errReported).
	open func(path, branch, command string) error
}

// multiplexers are those WT_MULTIPLEXER names, in the order auto tries them: tmux and Zellij run inside
// terminal apps such as Rex, so they come first.
var multiplexers = []*multiplexer{
	{name: "tmux", title: "tmux", inside: func() bool { return os.Getenv("TMUX") != "" }, check: tmuxCheck, open: tmuxOpen},
	{name: "zellij", title: "Zellij", inside: func() bool { return os.Getenv("ZELLIJ") != "" }, check: zellijCheck, open: zellijOpen},
	{name: "rex", title: "Rex", inside: rexInside, check: rexCheck, open: rexOpen},
	{name: "command", title: "WT_OPEN_COMMAND", check: commandCheck, open: commandOpen},
}

// mux is the multiplexer worktrees open in, once muxPreflight has picked and checked it.
var mux *multiplexer

const (
	// rexLabelSize fits Rex's 128-character labels.
	rexLabelSize = 111
	// zellijLabelMax is the longest label a Zellij session gets: the 24 bytes that keep its socket,
	// $TMPDIR/zellij-<uid>/contract_version_1/<label>, within the 103 bytes macOS allows when $TMPDIR is the
	// usual 49 bytes (with its last slash) and the uid has 3 digits. A longer socket folder makes labels
	// shorter (zellijLabelSize), but a shorter one doesn't make them longer: sessions are found by name, so a
	// longer label would lose the sessions already open.
	zellijLabelMax = 24
	// labelSuffixSize is the size of the -<path hash> that ends every label: a dash and 10 hexadecimal digits.
	labelSuffixSize = 11
)

// muxSetting is the multiplexer WT_MULTIPLEXER names, or nil for auto. Commands check it before any picker
// shows, so that a typo fails first.
func muxSetting() (*multiplexer, error) {
	setting := os.Getenv("WT_MULTIPLEXER")
	if setting == "" || setting == "auto" {
		return nil, nil
	}
	names := []string{"auto"}
	for _, m := range multiplexers {
		if m.name == setting {
			return m, nil
		}
		names = append(names, m.name)
	}
	last := len(names) - 1
	wtError(fmt.Sprintf("WT_MULTIPLEXER must be %s or %s, not '%s'", strings.Join(names[:last], ", "), names[last], setting))
	return nil, errReported
}

// muxPreflight picks the multiplexer and checks it can open a worktree, before wt changes anything. A
// multiplexer that's been picked is never swapped for another when it fails.
func muxPreflight() error {
	if mux != nil {
		return nil
	}
	picked, err := muxSetting()
	if err != nil {
		return err
	}
	if picked == nil {
		picked = multiplexers[0]
		for _, m := range multiplexers {
			if m.inside != nil && m.inside() {
				picked = m
				break
			}
		}
	}
	if err := picked.check(); err != nil {
		return err
	}
	mux = picked
	return nil
}

// muxOpenWorktree opens the worktree at path, on branch, in the multiplexer, with command instead of a shell
// when it isn't empty. The worktree stays when that fails.
func muxOpenWorktree(path, branch, command string) error {
	if err := muxPreflight(); err != nil {
		return err
	}
	err := mux.open(path, branch, command)
	if err != nil && !errors.Is(err, errReported) {
		wtError(fmt.Sprintf("worktree ready at %s; %s session could not be opened: %v", path, mux.title, err))
		return errReported
	}
	return err
}

// canonical is path made absolute, with symlinks resolved, so that a worktree reached through a symlink
// opens the same session.
func canonical(path string) (string, error) {
	resolved, err := filepath.Abs(path)
	if err == nil {
		resolved, err = filepath.EvalSymlinks(resolved)
	}
	if err != nil {
		return "", fmt.Errorf("can't resolve %s", path)
	}
	return resolved, nil
}

// sessionLabel names the session of the worktree at canonical path, on branch, <repo>-<branch>-<path hash>,
// in at most size bytes, labelSuffixSize+utf8.UTFMax or more, to leave room for a whole character of the
// name. The hash tells apart the same branch in two repositories, and is kept whole when a long name is
// cut. The hash is git's object ID of the path, as `git hash-object` gives it.
func sessionLabel(path, branch string, size int) string {
	common, _ := gitOutput("-C", path, "rev-parse", "--path-format=absolute", "--git-common-dir")
	repo := common[:max(strings.LastIndex(common, "/"), 0)]
	name := []rune(repo[strings.LastIndex(repo, "/")+1:] + "-" + branch)
	for i, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-", r) {
			name[i] = '_'
		}
	}
	hash := sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(path), path)))
	suffix := "-" + hex.EncodeToString(hash[:])[:labelSuffixSize-1]
	label := string(name)
	if cut := size - len(suffix); len(label) > cut {
		for cut > 0 && !utf8.RuneStart(label[cut]) {
			cut--
		}
		label = label[:cut]
	}
	return label + suffix
}

// tmux

// tmuxCheck checks tmux is there.
func tmuxCheck() error {
	if _, err := exec.LookPath("tmux"); err != nil {
		wtError("tmux not found")
		return errReported
	}
	return nil
}

// tmuxOpen switches to (or, outside tmux, attaches) the tmux session named after the branch, creating it in
// the worktree. Names don't include the repository, so the same branch in two repositories shares one.
// A command runs in a new window of the session, or in the first window of the session it creates. tmux
// reports its own errors.
func tmuxOpen(path, branch, command string) error {
	session := strings.NewReplacer("/", "_", ".", "_", ":", "_").Replace(branch)
	tmux := func(args ...string) error {
		cmd := exec.Command("tmux", args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if cmd.Run() != nil {
			return errReported
		}
		return nil
	}
	inside := os.Getenv("TMUX") != ""
	window := []string{"-c", path}
	if command != "" {
		// tmux reads an argument ending in ";" as a command separator, dropping a backslash before it, so a
		// command ending in ";" (find -exec ... \;) needs one more.
		if strings.HasSuffix(command, ";") {
			command = command[:len(command)-1] + `\;`
		}
		window = append(window, "/bin/sh", "-c", command)
	}
	if command == "" && !inside {
		return tmux(append([]string{"new-session", "-A", "-s", session}, window...)...)
	}
	exists := exec.Command("tmux", "has-session", "-t", "="+session).Run() == nil
	if !exists && !inside {
		// Attached as it's created: -A would attach to a session created since the check, without the command.
		return tmux(append([]string{"new-session", "-s", session}, window...)...)
	}
	var err error
	if !exists {
		err = tmux(append([]string{"new-session", "-d", "-s", session}, window...)...)
	} else if command != "" {
		// The trailing colon picks the session's next free window index.
		err = tmux(append([]string{"new-window", "-t", "=" + session + ":"}, window...)...)
	}
	if err != nil {
		return err
	}
	if inside {
		return tmux("switch-client", "-t", "="+session)
	}
	return tmux("attach-session", "-t", "="+session)
}

// Zellij

// pushPath appends elem to path, after a slash unless path is empty or ends in one, as Rust's PathBuf::push
// does for Zellij. filepath.Join would also clean the result, and Zellij limits the length of what it built.
func pushPath(path, elem string) string {
	if path == "" || strings.HasSuffix(path, "/") {
		return path + elem
	}
	return path + "/" + elem
}

// zellijSocketDir is the folder of Zellij's session sockets, found as Zellij finds it: $ZELLIJ_SOCKET_DIR,
// else the runtime folder, $XDG_RUNTIME_DIR/zellij, else zellij-<uid> in the temp folder; then
// contract_version_1 (zellij-utils/src/consts.rs:332-347 in v0.45.1, 282-297 in v0.44.0). The runtime folder
// is for an absolute $XDG_RUNTIME_DIR only, and macOS has none (directories crate, src/lin.rs:72 and
// src/mac.rs:82, the same in 5.0 as in 6.0).
func zellijSocketDir() string {
	dir, set := os.LookupEnv("ZELLIJ_SOCKET_DIR")
	if !set {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); runtime.GOOS != "darwin" && filepath.IsAbs(xdg) {
			dir = pushPath(xdg, "zellij")
		} else {
			dir = pushPath(os.TempDir(), "zellij-"+strconv.Itoa(os.Getuid()))
		}
	}
	return pushPath(dir, "contract_version_1")
}

// zellijLabelSize is the longest label a Zellij session can have: zellijLabelMax, or fewer bytes when the
// session's socket, <socket folder>/<label>, would reach the length Zellij turns down: 104 on macOS, 108
// elsewhere (zellij-client/src/lib.rs:357-372 and zellij-utils/src/consts.rs:325-329, v0.45.1). v0.44.0
// checks --session alone (zellij-utils/src/cli.rs:13-35), against 108 on macOS too, so a label that fits
// those limits fits it as well.
func zellijLabelSize() int {
	longest := 107
	if runtime.GOOS == "darwin" {
		longest = 103
	}
	return min(zellijLabelMax, longest-len(zellijSocketDir())-1)
}

// zellijVersion matches the output of zellij --version, as zellij 0.45.1, for its major, minor and patch
// numbers.
var zellijVersion = regexp.MustCompile(`^zellij ([0-9]+)\.([0-9]+)(?:\.([0-9]+))?`)

// zellijInstalled is what zellij --version says, and the three numbers in it: 0.0.0 when it says none.
func zellijInstalled() (string, []int) {
	out, _ := exec.Command("zellij", "--version").Output()
	version := strings.TrimSpace(string(out))
	numbers := make([]int, 3)
	if m := zellijVersion.FindStringSubmatch(version); m != nil {
		for i := range numbers {
			// Atoi only fails on a missing patch number, or on one too big for an int, which is later than any
			numbers[i], _ = strconv.Atoi(m[i+1])
		}
	}
	return version, numbers
}

// zellijSince tells whether version numbers are major.minor.patch or later.
func zellijSince(numbers []int, major, minor, patch int) bool {
	return slices.Compare(numbers, []int{major, minor, patch}) >= 0
}

// zellijCheck checks zellij is there, that its socket folder leaves room for session names and, inside
// Zellij, that it can switch sessions from the command line, which came with Zellij 0.44.
func zellijCheck() error {
	if _, err := exec.LookPath("zellij"); err != nil {
		wtError("zellij not found")
		return errReported
	}
	// The name must keep a whole character: cut to nothing, the label would start with the hash's dash, which
	// Zellij's command line takes for an option.
	if zellijLabelSize() < labelSuffixSize+utf8.UTFMax {
		wtError("Zellij's socket folder " + zellijSocketDir() + " is too long for session names: set a shorter ZELLIJ_SOCKET_DIR")
		return errReported
	}
	if os.Getenv("ZELLIJ") == "" {
		return nil
	}
	if version, numbers := zellijInstalled(); !zellijSince(numbers, 0, 44, 0) {
		wtError("switching Zellij sessions needs zellij 0.44 or later, not '" + version + "'")
		return errReported
	}
	return nil
}

// zellijOpen switches to (or, outside Zellij, attaches) the worktree's Zellij session (one per worktree),
// creating it in the worktree when there's none. Sessions are found by name, so a renamed one is no longer
// reused. A command runs in a new tab of the session, shown; or in the first tab of the session created for
// it, from zellij 0.45.1, which can start a session with one: before, the new session has its shell tab
// first. Attaching shows Zellij's own errors, and returns how it ended.
func zellijOpen(path, branch, command string) error {
	path, err := canonical(path)
	if err != nil {
		return err
	}
	session := sessionLabel(path, branch, zellijLabelSize())
	inside := os.Getenv("ZELLIJ") != ""
	if command == "" {
		if inside {
			return zellijSwitch(session, path)
		}
		return zellijAttach(session, path).Run()
	}
	// zellijCheck doesn't know there's a command, so its version is checked here, before Zellij is changed
	version, numbers := zellijInstalled()
	if !zellijSince(numbers, 0, 44, 0) {
		return fmt.Errorf("opening a worktree with a command needs zellij 0.44 or later, not '%s'", version)
	}
	if zellijSince(numbers, 0, 45, 1) {
		exists, err := zellijSessionExists(session)
		if err != nil {
			return err
		}
		if !exists {
			return zellijCreate(session, path, command, inside)
		}
	}
	// The session is shown before the tab is opened: zellij 0.45 has no room for a tab when no client is
	// connected to size it.
	if inside {
		if err := zellijSwitch(session, path); err != nil {
			return err
		}
		return zellijTab(session, path, command, nil)
	}
	attach := zellijAttach(session, path)
	if err := attach.Start(); err != nil {
		return err
	}
	ended := make(chan struct{})
	var attachErr error
	go func() {
		attachErr = attach.Wait()
		close(ended)
	}()
	tabErr := zellijTab(session, path, command, ended)
	<-ended
	if attachErr != nil {
		return attachErr
	}
	return tabErr
}

// zellijAttach is the command that attaches to the session in wt's terminal, creating it in the worktree at
// path when there's none.
func zellijAttach(session, path string) *exec.Cmd {
	// attach has no --cwd: a new session starts in the default cwd, which options sets over the
	// configuration's, or else in the directory zellij runs in. An existing session stays as it is.
	return zellijTerminal(path, "attach", "--create", session, "options", "--default-cwd", path)
}

// zellijTerminal is zellij with args, run in the directory dir and wt's terminal.
func zellijTerminal(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("zellij", args...)
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd
}

// zellijSwitch switches the client of the Zellij session wt runs in to the worktree's session.
func zellijSwitch(session, path string) error {
	// switch-session creates a missing session in --cwd, and leaves an existing one as it is
	out, err := exec.Command("zellij", "action", "switch-session", session, "--cwd", path).CombinedOutput()
	if err != nil {
		return zellijFailure(out, err)
	}
	return nil
}

// zellijFailure is why a zellij command failed: its message, or else how it ended.
func zellijFailure(out []byte, err error) error {
	if msg := strings.TrimRight(string(out), "\n"); msg != "" {
		return errors.New(msg)
	}
	return err
}

// zellijSessionExists tells whether Zellij has a session called name, running or exited: attaching to an
// exited one brings it back as it was.
func zellijSessionExists(name string) (bool, error) {
	out, err := exec.Command("zellij", "list-sessions", "--short", "--no-formatting").Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			msg := strings.TrimSpace(string(exit.Stderr))
			// Zellij exits 1 saying so when it has no sessions, as it does for a failure
			if strings.Contains(msg, "No active zellij sessions found") {
				return false, nil
			}
			if msg != "" {
				err = errors.New(msg)
			}
		}
		return false, fmt.Errorf("can't list Zellij sessions: %w", err)
	}
	return slices.Contains(lines(string(out)), name), nil
}

// zellijCreate creates the session with command in its first tab, in the worktree at path, and shows it:
// attaching to it as it's created, or, inside Zellij, creating it in the background to switch to it. Zellij
// has no way to create a session only when there's none: one created since zellijOpen looked is attached to
// as it is, and the command isn't run.
func zellijCreate(session, path, command string, inside bool) error {
	if !inside {
		return zellijTerminal(path, "attach", "--create", session, "--", "/bin/sh", "-c", command).Run()
	}
	cmd := exec.Command("zellij", "attach", "--create-background", session, "--", "/bin/sh", "-c", command)
	cmd.Dir = path
	if out, err := cmd.CombinedOutput(); err != nil {
		return zellijFailure(out, err)
	}
	return zellijSwitch(session, path)
}

// zellijClientWait is how long to wait for a client to connect to a session: the one attaching or switching
// takes milliseconds, and Zellij a few seconds at most to bring an exited session back.
var zellijClientWait = 10 * time.Second

const zellijPoll = 50 * time.Millisecond

// zellijTab opens a tab running command, in the worktree at path, in the session. It waits for a client to
// be connected to the session first, to show the tab and to size it, until ended (if not nil) is closed by
// the attach meant to connect it. Opening the tab is never retried: a failure may come after the command
// started.
func zellijTab(session, path, command string, ended <-chan struct{}) error {
	deadline := time.Now().Add(zellijClientWait)
	for last := false; !zellijHasClient(session); {
		if last {
			return fmt.Errorf("attaching to session %s ended with no client connected to it: the command wasn't started", session)
		}
		select {
		case <-ended:
			// one more look at the clients, since the attach may have ended after one connected
			last = true
		case <-time.After(zellijPoll):
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no client connected to session %s in %s: the command wasn't started", session, zellijClientWait)
		}
	}
	out, err := exec.Command("zellij", "--session", session, "action", "new-tab", "--cwd", path, "--", "/bin/sh", "-c", command).CombinedOutput()
	if err != nil {
		return fmt.Errorf("can't open a tab in session %s: %w", session, zellijFailure(out, err))
	}
	return nil
}

// zellijHasClient tells whether a client is connected to the session: zellij lists them under a header.
func zellijHasClient(session string) bool {
	out, err := exec.Command("zellij", "--session", session, "action", "list-clients").Output()
	return err == nil && len(lines(string(out))) > 1
}

// Rex

// rexSession is the session wt runs in, as the Rex server finds it from REX_BLOCK, which Rex sets in its
// terminals, or REX_SESSION, which must match. Checking an inherited one never starts a server.
func rexSession() string {
	session := os.Getenv("REX_SESSION")
	if session == "" && os.Getenv("REX_BLOCK") == "" {
		return ""
	}
	out, err := exec.Command("rex", "--autostart=false", "whoami", "--json").Output()
	var whoami struct {
		SessionID string `json:"session_id"`
	}
	if err == nil && json.Unmarshal(out, &whoami) == nil && whoami.SessionID != "" && (session == "" || whoami.SessionID == session) {
		return whoami.SessionID
	}
	return ""
}

func rexInside() bool { return rexSession() != "" }

// rexClientID is the app chosen during preflight, pinned so connecting another app while wt opens the
// worktree can't change which app shows its session.
var rexClientID string

type rexClient struct {
	ClientID string `json:"client_id"`
	Info     struct {
		Kind, Label, Name, Platform string
	}
	ConnectionState string   `json:"connection_state"`
	SessionIDs      []string `json:"session_ids"`
}

// rexApps lists connected app clients, not the CLI clients that also appear in rex client ls --json.
func rexApps() ([]rexClient, error) {
	out, err := exec.Command("rex", "--autostart=false", "client", "ls", "--json").CombinedOutput()
	if err != nil {
		if msg := strings.TrimRight(string(out), "\n"); msg != "" {
			return nil, errors.New(msg)
		}
		return nil, err
	}
	var list struct{ Clients []rexClient }
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("can't read rex client ls: %w", err)
	}
	var apps []rexClient
	for _, client := range list.Clients {
		if client.Info.Kind == "app" && (client.ConnectionState == "" || client.ConnectionState == "connected") {
			if client.ClientID == "" {
				return nil, errors.New("rex client ls returned an app without a client_id")
			}
			apps = append(apps, client)
		}
	}
	return apps, nil
}

// rexPickClient lets the user choose among app clients. The selected row must be one we supplied: the
// visible label (possibly shared by several apps) never becomes the Rex target, only its full client ID.
func rexPickClient(apps []rexClient) (string, error) {
	session := rexSession()
	rows := make([]string, len(apps))
	for i, app := range apps {
		name := app.Info.Name
		if app.Info.Label != "" {
			name = app.Info.Label
			if app.Info.Name != "" {
				name += " (" + app.Info.Name + ")"
			}
		}
		if name == "" {
			name = "Rex app"
		}
		if app.Info.Platform != "" {
			name += " on " + app.Info.Platform
		}
		mark := "  "
		if session != "" && slices.Contains(app.SessionIDs, session) {
			mark = "* "
		}
		short := app.ClientID[max(0, len(app.ClientID)-12):]
		rows[i] = fmt.Sprintf("%s%s [%s]\t%d", mark, strconv.Quote(name), strconv.Quote(short), i)
	}
	out, code := pick(rows, "--height=40%", "--no-multi", "--no-exit-0", "--no-expect", "--no-sort",
		"--delimiter=\t", "--with-nth=1", "--prompt=Rex app> ",
		"--header=Choose the Rex app to show the worktree in (* attached to this session)")
	switch code {
	case fzf.ExitInterrupt, fzf.ExitNoMatch:
		return "", errCancelled
	case fzf.ExitOk:
		if len(out) == 0 {
			return "", errCancelled
		}
		for i, row := range rows {
			if out[len(out)-1] == row {
				return apps[i].ClientID, nil
			}
		}
		wtError("invalid Rex app picker selection")
	default:
		wtError("can't pick a Rex app interactively: set REX_CLIENT to a client ID from rex client ls")
	}
	return "", errReported
}

// rexCheck chooses and checks the Rex app before wt changes a worktree. REX_CLIENT overrides the picker.
func rexCheck() error {
	rexClientID = ""
	if _, err := exec.LookPath("rex"); err != nil {
		wtError("opening worktrees in Rex needs rex")
		return errReported
	}
	target := os.Getenv("REX_CLIENT")
	if target == "" {
		apps, err := rexApps()
		if err != nil {
			wtError("can't list Rex apps: " + err.Error())
			return errReported
		}
		switch len(apps) {
		case 0:
			wtError("no Rex app to open worktrees in")
			return errReported
		case 1:
			target = apps[0].ClientID
		default:
			if target, err = rexPickClient(apps); err != nil {
				return err
			}
		}
	}
	out, err := exec.Command("rex", "--autostart=false", "-C", target, "client", "inspect", "--json").CombinedOutput()
	if err != nil {
		wtError("can't inspect Rex app " + target + ": " + strings.TrimRight(string(out), "\n"))
		return errReported
	}
	var client struct {
		Client struct {
			ClientID string `json:"client_id"`
		}
		Actions []struct{ Name string }
	}
	if json.Unmarshal(out, &client) != nil || client.Client.ClientID == "" {
		wtError("can't read Rex app details (invalid JSON or missing client_id)")
		return errReported
	}
	canSelect := false
	for _, action := range client.Actions {
		canSelect = canSelect || action.Name == "session.select"
	}
	if !canSelect {
		wtError("the Rex app can't show sessions (no session.select action)")
		return errReported
	}
	rexClientID = client.Client.ClientID
	return nil
}

// rexOpen shows the worktree's Rex session (one per worktree), creating it in the worktree when there's
// none. Sessions are found by their exact label, so a renamed one is no longer reused. A command runs in a
// new window of the session, shown, or in the first window of the session it creates.
func rexOpen(path, branch, command string) error {
	path, err := canonical(path)
	if err != nil {
		return err
	}
	label := sessionLabel(path, branch, rexLabelSize)
	ids, err := rexSessions(label)
	if err != nil {
		return err
	}
	if len(ids) == 1 && command != "" {
		return rexOpenWindow(ids[0], path, command)
	}
	if len(ids) == 0 {
		args := []string{"new", label, "-c", path, "--json"}
		if command != "" {
			args = append(args, "--", "/bin/sh", "-c", command)
		}
		out, err := exec.Command("rex", args...).CombinedOutput()
		var created struct {
			SessionID string `json:"session_id"`
		}
		if err == nil && json.Unmarshal(out, &created) == nil && created.SessionID != "" {
			ids = []string{created.SessionID}
		} else {
			// rex new may have created the session, and started its command, even though it failed or timed
			// out: look again rather than retry
			if ids, err = rexSessions(label); err != nil {
				return err
			}
			if len(ids) == 0 {
				if msg := strings.TrimRight(string(out), "\n"); msg != "" {
					return errors.New(msg)
				}
				return errors.New("rex new failed")
			}
		}
	}
	if len(ids) > 1 {
		return fmt.Errorf("several sessions are labelled %s: %s", label, strings.Join(ids, ", "))
	}
	return rexSelect(ids[0], "")
}

// rexOpenWindow runs command in a new window of the session, in the worktree at path, and shows it. A
// failed or unreadable rex window new may still have started the command, so it's never retried.
func rexOpenWindow(id, path, command string) error {
	out, err := exec.Command("rex", "window", "new", "-s", id, "-c", path, "--json", "--", "/bin/sh", "-c", command).CombinedOutput()
	if err != nil {
		return fmt.Errorf("can't open window in session %s: %s", id, strings.TrimRight(string(out), "\n"))
	}
	var window struct {
		WindowID string `json:"window_id"`
	}
	if json.Unmarshal(out, &window) != nil || window.WindowID == "" {
		return fmt.Errorf("can't read rex window new response for session %s: invalid JSON or missing window_id", id)
	}
	return rexSelect(id, window.WindowID)
}

// rexSelect shows the session in the Rex app, at windowID when it's not empty.
func rexSelect(sessionID, windowID string) error {
	args := []string{"-C", rexClientID, "do", "session.select", "session_id=" + sessionID}
	if windowID != "" {
		args = append(args, "window_id="+windowID)
	}
	if out, err := exec.Command("rex", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("can't show session %s: %s", sessionID, strings.TrimRight(string(out), "\n"))
	}
	return nil
}

// rexSessions lists the IDs of the Rex sessions labelled exactly label.
func rexSessions(label string) ([]string, error) {
	out, err := exec.Command("rex", "ls", "--json").CombinedOutput()
	if err != nil {
		return nil, errors.New(strings.TrimRight(string(out), "\n"))
	}
	var list struct {
		Sessions []struct {
			SessionID string `json:"session_id"`
			Label     string
		}
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("can't read rex ls: %w", err)
	}
	var ids []string
	for _, s := range list.Sessions {
		if s.Label == label {
			ids = append(ids, s.SessionID)
		}
	}
	return ids, nil
}

// WT_OPEN_COMMAND

// commandCheck checks there's a WT_OPEN_COMMAND to run, and sh to run it with.
func commandCheck() error {
	if strings.TrimSpace(os.Getenv("WT_OPEN_COMMAND")) == "" {
		wtError("WT_MULTIPLEXER=command needs WT_OPEN_COMMAND")
		return errReported
	}
	if _, err := exec.LookPath("sh"); err != nil {
		wtError("running WT_OPEN_COMMAND needs sh")
		return errReported
	}
	return nil
}

// commandOpen runs WT_OPEN_COMMAND with sh, in the worktree and in wt's terminal. The worktree comes in
// WT_WORKTREE, WT_BRANCH and WT_SESSION, and the command to run in it, a shell snippet, in WT_COMMAND (empty
// to open a shell, and set then too, so that none inherited is taken for it), rather than in the command's
// text, so that no branch name or command can change what it runs. The command reports its own errors; wt
// adds how it ended.
func commandOpen(path, branch, command string) error {
	dir, err := canonical(path)
	if err == nil {
		cmd := exec.Command("sh", "-c", os.Getenv("WT_OPEN_COMMAND"))
		cmd.Dir = dir
		cmd.Env = append(cmd.Environ(), "WT_WORKTREE="+dir, "WT_BRANCH="+branch, "WT_SESSION="+sessionLabel(dir, branch, rexLabelSize), "WT_COMMAND="+command)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		err = cmd.Run()
	}
	if err != nil {
		wtError(fmt.Sprintf("worktree ready at %s; WT_OPEN_COMMAND failed: %v", path, err))
		return errReported
	}
	return nil
}

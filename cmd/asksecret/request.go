package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"asksecret/internal/relay"
	"asksecret/internal/store"
)

type Field struct {
	Name      string `json:"name"`
	Label     string `json:"label,omitempty"`
	Multiline bool   `json:"multiline,omitempty"`
}

// daemonConfig is handed to the detached daemon on stdin.
type daemonConfig struct {
	Fields  []Field       `json:"fields"`
	Note    string        `json:"note"`
	From    string        `json:"from"`
	Mode    string        `json:"mode"`
	Relay   string        `json:"relay"`
	EnvFile string        `json:"env_file"`
	Dir     string        `json:"dir"`
	TTL     time.Duration `json:"ttl"`
	Open    bool          `json:"open"`
	// Share, if set, makes the helper serve a one-time share on this machine
	// instead of a request. It is the sealed-to-be payload and holds values.
	Share []byte `json:"share,omitempty"`
}

func configuredRelay(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv("ASKSECRET_RELAY"); v != "" {
		return v
	}
	if dir, err := os.UserConfigDir(); err == nil {
		if b, err := os.ReadFile(filepath.Join(dir, "ask-for-secrets", "relay")); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

func relayConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ask-for-secrets", "relay"), nil
}

// cmdRelay shows or changes the saved relay address.
func cmdRelay(args []string) error {
	path, err := relayConfigPath()
	if err != nil {
		return err
	}
	switch {
	case len(args) == 0 || (len(args) == 1 && args[0] == "show"):
		rel := configuredRelay("")
		if rel == "" {
			fmt.Println("relay: none configured (links are served from this machine and only open here)")
			return nil
		}
		src := path
		if os.Getenv("ASKSECRET_RELAY") != "" {
			src = "$ASKSECRET_RELAY"
		}
		fmt.Printf("relay: %s (from %s)\n", rel, src)
		return nil
	case len(args) == 2 && args[0] == "set":
		rel, err := checkRelayURL(args[1])
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(rel+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Printf("relay: %s saved in %s\n", rel, path)
		return nil
	case len(args) == 1 && args[0] == "unset":
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		fmt.Println("relay: none configured")
		return nil
	}
	return errors.New("usage: asksecret relay [show | set URL | unset]")
}

func checkRelayURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid relay URL %q", raw)
	}
	loopback := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return "", errors.New("relay URL must be https")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), nil
}

// chooseMode settles where the page is served from: this machine, or a relay.
func chooseMode(mode, relayFlag string, away bool) (string, string, error) {
	rel := configuredRelay(relayFlag)
	switch mode {
	case "local":
		return "local", "", nil
	case "relay":
	case "auto":
		switch {
		case rel != "":
		case graphicalSession() && !away:
			return "local", "", nil
		default:
			// A link to 127.0.0.1 is no use to someone who is not at this
			// machine, and choosing a relay for them is not ours to do.
			fmt.Println("status: needs a relay")
			fmt.Println("reason: the person who will open the link is not at this machine (remote session, SSH or no display), so a link to 127.0.0.1 would not open for them, and no relay is configured")
			fmt.Println("next: ask the user in chat which relay to use, then save their choice with: asksecret relay set URL")
			fmt.Println("      and run the command again. If they are in fact at this machine, add --mode local instead.")
			return "", "", exitError(4)
		}
	default:
		return "", "", errors.New("--mode must be auto, local or relay")
	}
	if rel == "" {
		return "", "", errors.New("relay mode needs --relay, $ASKSECRET_RELAY or ~/.config/ask-for-secrets/relay")
	}
	rel, err := checkRelayURL(rel)
	return "relay", rel, err
}

// describeSelf is what the page shows as the origin of a request or share.
func describeSelf() string {
	host, _ := os.Hostname()
	cwd, _ := os.Getwd()
	return fmt.Sprintf("asksecret on %s (%s)", host, filepath.Base(cwd))
}

// startDaemon runs the detached helper, hands it cfg and returns its first line of output.
func startDaemon(cfg *daemonConfig) (*helloMsg, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	logf, err := os.OpenFile(filepath.Join(stateDir(), "daemon.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND|noFollow, 0o600)
	if err != nil {
		return nil, err
	}
	defer logf.Close()
	child := exec.Command(self, "_daemon")
	detach(child)
	child.Stderr = logf
	stdin, _ := child.StdinPipe()
	stdout, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		return nil, err
	}
	json.NewEncoder(stdin).Encode(cfg)
	stdin.Close()

	line, _ := bufio.NewReader(stdout).ReadString('\n')
	var hello helloMsg
	if err := json.Unmarshal([]byte(line), &hello); err != nil {
		return nil, errors.New("the background helper did not start; see " + logf.Name())
	}
	if hello.Err != "" {
		return nil, errors.New(hello.Err)
	}
	child.Process.Release()
	return &hello, nil
}

type helloMsg struct {
	Status
	Err string `json:"err"`
}

func cmdRequest(args []string) (string, error) {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	envFile := fs.String("env-file", "", "")
	dir := fs.String("dir", "", "")
	note := fs.String("note", "", "")
	ttl := fs.Duration("ttl", 10*time.Minute, "")
	mode := fs.String("mode", "auto", "")
	relayURL := fs.String("relay", "", "")
	noOpen := fs.Bool("no-open", false, "")
	away := fs.Bool("away", false, "")
	var multiline multiFlag
	fs.Var(&multiline, "multiline", "")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() == 0 {
		return "", errors.New("give at least one NAME to ask for")
	}
	if *envFile != "" && *dir != "" {
		return "", errors.New("use --env-file or --dir, not both")
	}
	if *ttl < 30*time.Second || *ttl > relay.MaxTTL {
		return "", errors.New("--ttl must be between 30s and 30m")
	}

	cfg := daemonConfig{Note: *note, TTL: *ttl, Dir: *dir}
	seen := map[string]bool{}
	for _, a := range fs.Args() {
		name, label, _ := strings.Cut(a, ":")
		if !store.NameRe.MatchString(name) {
			return "", fmt.Errorf("invalid name %q (use letters, digits and underscores)", name)
		}
		if seen[name] {
			return "", fmt.Errorf("duplicate name %q", name)
		}
		seen[name] = true
		cfg.Fields = append(cfg.Fields, Field{Name: name, Label: label})
	}
	for _, m := range multiline {
		found := false
		for i := range cfg.Fields {
			if cfg.Fields[i].Name == m {
				cfg.Fields[i].Multiline, found = true, true
			}
		}
		if !found {
			return "", fmt.Errorf("--multiline %s is not one of the requested names", m)
		}
	}
	if *envFile != "" {
		abs, err := filepath.Abs(*envFile)
		if err != nil {
			return "", err
		}
		// Name the real file, so what is printed (and checked against
		// .gitignore) is where the value will actually go.
		if real, err := filepath.EvalSymlinks(abs); err == nil && real != abs {
			fmt.Printf("note: %s is a symbolic link; the value will be written to %s\n", abs, real)
			abs = real
		}
		cfg.EnvFile = abs
	} else if cfg.Dir == "" {
		cfg.Dir = store.DefaultDir()
	} else if abs, err := filepath.Abs(cfg.Dir); err == nil {
		cfg.Dir = abs
	}

	var err error
	if cfg.Mode, cfg.Relay, err = chooseMode(*mode, *relayURL, *away); err != nil {
		return "", err
	}
	cfg.Open = !*noOpen && !*away && graphicalSession()
	cfg.From = describeSelf()

	hello, err := startDaemon(&cfg)
	if err != nil {
		return "", err
	}

	fmt.Printf("request: %s\n", hello.ID)
	fmt.Printf("url: %s\n", hello.URL)
	fmt.Printf("mode: %s\n", hello.Mode)
	fmt.Printf("asking for: %s\n", strings.Join(hello.Names, ", "))
	fmt.Printf("will store in: %s\n", hello.Dest)
	fmt.Printf("expires: %s\n", hello.Expires.Local().Format("15:04:05"))
	if cfg.Open {
		fmt.Println("browser: opened on this machine")
	}
	if hello.Warning != "" {
		fmt.Println("warning: " + hello.Warning)
	}
	fmt.Println("confirmation: required. After submitting, the user's page shows a code they must give you in chat.")
	fmt.Printf("next: give the user the url in your reply, and run in the background: asksecret wait %s\n", hello.ID)
	return hello.ID, nil
}

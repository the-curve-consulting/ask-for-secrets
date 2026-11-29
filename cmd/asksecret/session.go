package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Status is the daemon's on-disk progress record. It never holds a secret.
type Status struct {
	ID       string    `json:"id"`
	State    string    `json:"state"` // waiting | confirm | done | opened | lost | expired | failed | cancelled
	URL      string    `json:"url"`
	Mode     string    `json:"mode"`
	Names    []string  `json:"names"`
	Dest     string    `json:"dest"`
	Expires  time.Time `json:"expires"`
	Attempts int       `json:"attempts,omitempty"` // wrong confirmation codes so far
	Error    string    `json:"error,omitempty"`
	Warning  string    `json:"warning,omitempty"`
	PID      int       `json:"pid"`
	// For a one-time share (Kind "share"). The token can only withdraw the
	// share; it cannot read it. The link itself is never written here.
	Kind   string    `json:"kind,omitempty"`
	Relay  string    `json:"relay,omitempty"`
	Token  string    `json:"token,omitempty"`
	Opened time.Time `json:"opened,omitzero"`
}

var sessionIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// stateDir is where the helper and the CLI exchange status, confirmation and
// cancellation files. It must belong to this user alone: anyone who could
// write there could cancel a request or spend its confirmation attempts.
var stateDir = sync.OnceValue(func() string {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		base, _ = os.UserCacheDir()
	}
	if !filepath.IsAbs(base) {
		base = filepath.Join(os.TempDir(), fmt.Sprintf("ask-for-secrets-%d", os.Getuid()))
	}
	dir := filepath.Join(base, "ask-for-secrets")
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		err = checkPrivateDir(dir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "asksecret: cannot use state directory:", err)
		os.Exit(1)
	}
	return dir
})

func statusPath(id string) string  { return filepath.Join(stateDir(), id+".json") }
func confirmPath(id string) string { return filepath.Join(stateDir(), id+".confirm") }
func cancelPath(id string) string  { return filepath.Join(stateDir(), id+".cancel") }

// writeFileAtomic makes the file appear complete or not at all.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeStatus(st *Status) error {
	b, _ := json.Marshal(st)
	return writeFileAtomic(statusPath(st.ID), b)
}

func readStatus(id string) (*Status, error) {
	if !sessionIDRe.MatchString(id) {
		return nil, fmt.Errorf("invalid request id")
	}
	b, err := os.ReadFile(statusPath(id))
	if err != nil {
		return nil, fmt.Errorf("no such request %s", id)
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

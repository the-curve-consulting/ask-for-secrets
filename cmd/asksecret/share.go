package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"asksecret/internal/relay"
	"asksecret/internal/seal"
	"asksecret/internal/store"
)

// Sharing is the other direction: a value that is already stored goes to a
// person, once. It is sealed under a key that exists only in the link, left
// on the relay (or on a server in this process, in local mode), and erased
// when the first browser opens it. The value is never printed.

const (
	lower   = "abcdefghijkmnopqrstuvwxyz"
	upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	digit   = "23456789"
	symbols = "-_.!@#%^*+="
)

// newPassword draws from letters and digits that are hard to mistake for one
// another when read aloud or retyped, and contains each class at least once.
func newPassword(n int, withSymbols bool) string {
	classes := []string{lower, upper, digit}
	if withSymbols {
		classes = append(classes, symbols)
	}
	all := strings.Join(classes, "")
	for {
		b := make([]byte, n)
		for i := range b {
			k, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
			if err != nil {
				panic(err)
			}
			b[i] = all[k.Int64()]
		}
		ok := true
		for _, c := range classes {
			ok = ok && strings.ContainsAny(string(b), c)
		}
		if ok {
			return string(b)
		}
	}
}

// cmdGenerate stores new random passwords without showing them.
func cmdGenerate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	envFile := fs.String("env-file", "", "")
	dir := fs.String("dir", store.DefaultDir(), "")
	length := fs.Int("length", 24, "")
	withSymbols := fs.Bool("symbols", false, "")
	force := fs.Bool("force", false, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: asksecret generate [--env-file F | --dir D] [--length 24] [--symbols] [--force] NAME ...")
	}
	if *length < 8 || *length > 128 {
		return errors.New("--length must be between 8 and 128")
	}
	var have []string
	var err error
	where := *dir
	if *envFile != "" {
		where = *envFile
		if _, have, err = store.ParseEnv(*envFile); os.IsNotExist(err) {
			err = nil
		}
	} else {
		have, err = store.ListDir(*dir)
	}
	if err != nil {
		return err
	}
	values := map[string]string{}
	for _, n := range fs.Args() {
		if !store.NameRe.MatchString(n) {
			return fmt.Errorf("invalid name %q (use letters, digits and underscores)", n)
		}
		for _, h := range have {
			if h == n && !*force {
				return fmt.Errorf("%s is already stored in %s; add --force to replace it", n, where)
			}
		}
		values[n] = newPassword(*length, *withSymbols)
	}
	if *envFile != "" {
		err = store.UpsertEnv(*envFile, values)
	} else {
		err = store.WriteDir(*dir, values)
	}
	if err != nil {
		return err
	}
	fmt.Printf("generated: %s in %s (%d characters each, not shown)\n", strings.Join(fs.Args(), ", "), where, *length)
	fmt.Println("use: asksecret exec ... -- CMD to set it somewhere, and asksecret share to hand it to a person")
	return nil
}

type shareItem struct {
	Name  string `json:"name"`
	Label string `json:"label,omitempty"`
	Value string `json:"value"`
}

func cmdShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	envFile := fs.String("env-file", "", "")
	dir := fs.String("dir", store.DefaultDir(), "")
	note := fs.String("note", "", "")
	expires := fs.Duration("expires", 0, "")
	mode := fs.String("mode", "auto", "")
	relayURL := fs.String("relay", "", "")
	away := fs.Bool("away", false, "")
	forget := fs.Bool("forget", false, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: asksecret share [--env-file F | --dir D] [--expires 24h] [--note TEXT] [--forget] NAME[:label] ...")
	}
	var items []shareItem
	var names []string
	seen := map[string]bool{}
	for _, a := range fs.Args() {
		name, label, _ := strings.Cut(a, ":")
		if !store.NameRe.MatchString(name) {
			return fmt.Errorf("invalid name %q (use letters, digits and underscores)", name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate name %q", name)
		}
		seen[name] = true
		names = append(names, name)
		items = append(items, shareItem{Name: name, Label: label})
	}
	var values map[string]string
	var err error
	where := *dir
	if *envFile != "" {
		where = *envFile
		values, _, err = store.ParseEnv(*envFile)
	} else {
		values, err = store.ReadDir(*dir, names)
	}
	if err != nil {
		return err
	}
	for i := range items {
		v, ok := values[items[i].Name]
		if !ok {
			return fmt.Errorf("%s is not stored in %s", items[i].Name, where)
		}
		if !utf8.ValidString(v) {
			// The page shows text. Anything else would arrive altered.
			return fmt.Errorf("%s is not text, so it cannot be shared this way", items[i].Name)
		}
		items[i].Value = v
	}

	m, rel, err := chooseMode(*mode, *relayURL, *away)
	if err != nil {
		return err
	}
	// A local share lives in a helper process on this machine, so it is kept short.
	ttl, max := *expires, relay.MaxShareTTL
	if m == "local" {
		max = time.Hour
	}
	if ttl == 0 {
		if ttl = 24 * time.Hour; m == "local" {
			ttl = 10 * time.Minute
		}
	}
	if ttl < time.Minute || ttl > max {
		return fmt.Errorf("--expires must be between 1m and %s in %s mode", max, m)
	}
	payload, _ := json.Marshal(map[string]any{"v": 3, "items": items, "note": *note})
	if len(payload) > relay.MaxBody-1024 {
		return errors.New("too much to share in one link")
	}

	var st *Status
	var link string
	if m == "local" {
		// Never opened in a browser from here: that would put the link, which
		// is all it takes to read the value, in a process's arguments.
		cfg := daemonConfig{Mode: "local", TTL: ttl, Share: payload}
		for _, n := range names {
			cfg.Fields = append(cfg.Fields, Field{Name: n})
		}
		hello, err := startDaemon(&cfg)
		if err != nil {
			return err
		}
		st, link = &hello.Status, hello.URL
	} else {
		c := newClient(rel)
		warning, err := verifyAssets(context.Background(), c)
		if err != nil {
			return err
		}
		if st, link, err = postShare(c, payload, ttl, names); err != nil {
			return err
		}
		st.Mode, st.Relay, st.Warning = "relay", rel, warning
		if err := writeStatus(st); err != nil {
			return err
		}
	}

	fmt.Printf("share: %s\n", st.ID)
	fmt.Printf("url: %s\n", link)
	fmt.Printf("mode: %s\n", st.Mode)
	fmt.Printf("sharing: %s\n", strings.Join(names, ", "))
	fmt.Printf("expires: %s\n", st.Expires.Local().Format("2006-01-02 15:04"))
	if st.Warning != "" {
		fmt.Println("warning: " + st.Warning)
	}
	if *forget {
		if *envFile != "" {
			err = store.RemoveEnv(*envFile, names)
		} else {
			err = store.RemoveDir(*dir, names)
		}
		if err != nil {
			fmt.Println("warning: could not remove the local copy: " + err.Error())
		} else {
			fmt.Printf("forgotten: the local copy of %s was removed from %s\n", strings.Join(names, ", "), where)
		}
	}
	fmt.Println("opens: once. The link is as sensitive as the value until it is opened: give it only to the person it is for, and do not open it yourself.")
	fmt.Printf("next: give the url to the recipient; to see whether it was opened, run: asksecret wait %s\n", st.ID)
	return nil
}

func newClient(base string) *client {
	return &client{base: base, token: seal.RandomID(32), http: &http.Client{
		Timeout: 45 * time.Second,
		// A relay has no reason to send the CLI anywhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// postShare seals the payload under a fresh link secret and leaves it at
// c.base. It returns the status record and the link, which is not kept.
func postShare(c *client, payload []byte, ttl time.Duration, names []string) (*Status, string, error) {
	secret := seal.NewShare()
	id, key, err := seal.DeriveShare(secret)
	// The id is typed back as a command argument, where a leading dash would read as a flag.
	for err == nil && strings.HasPrefix(id, "-") {
		secret = seal.NewShare()
		id, key, err = seal.DeriveShare(secret)
	}
	if err != nil {
		return nil, "", err
	}
	blob, err := seal.SealMeta(key, id, payload)
	if err != nil {
		return nil, "", err
	}
	c.id = id
	authHash := sha256.Sum256([]byte(c.token))
	body, _ := json.Marshal(map[string]any{
		"id": id, "auth": base64.RawURLEncoding.EncodeToString(authHash[:]), "ttl": int(ttl.Seconds()),
		"blob": base64.RawURLEncoding.EncodeToString(blob),
	})
	code, msg, err := c.do(context.Background(), "POST", "/api/d", body, false)
	switch {
	case err != nil:
		return nil, "", fmt.Errorf("cannot reach relay: %w", err)
	case code == http.StatusNotFound || code == http.StatusMethodNotAllowed:
		return nil, "", errors.New("this relay does not support sharing; it runs an older version")
	case code == http.StatusUnprocessableEntity:
		return nil, "", fmt.Errorf("%s; use a shorter --expires", strings.TrimSpace(string(msg)))
	case code != http.StatusCreated:
		return nil, "", fmt.Errorf("relay refused the share (status %d)", code)
	}
	return &Status{
		ID: id, Kind: "share", State: "waiting", Names: names, Token: c.token,
		Expires: time.Now().Add(ttl),
	}, c.base + "/#view." + secret, nil
}

// shareState asks where a share has got to: waiting, opened (with the time), or gone.
func shareState(c *client) (state string, opened time.Time, err error) {
	code, b, err := c.do(context.Background(), "GET", "/api/d/"+c.id, nil, false)
	if err != nil {
		return "", opened, err
	}
	if code == http.StatusNotFound {
		return "gone", opened, nil
	}
	var out struct {
		State  string `json:"state"`
		Opened int64  `json:"opened"`
	}
	if code != http.StatusOK || json.Unmarshal(b, &out) != nil {
		return "", opened, fmt.Errorf("relay answered %d", code)
	}
	if out.Opened != 0 {
		opened = time.Unix(out.Opened, 0)
	}
	return out.State, opened, nil
}

// shareDaemon serves one share from this machine until it is opened,
// withdrawn or out of time.
func shareDaemon(cfg *daemonConfig, hello *json.Encoder, die func(error)) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		die(err)
	}
	go http.Serve(ln, relay.New(relay.Options{AllowedHost: ln.Addr().String(), MaxSessions: 1}))
	c := newClient("http://" + ln.Addr().String())
	var names []string
	for _, f := range cfg.Fields {
		names = append(names, f.Name)
	}
	st, link, err := postShare(c, cfg.Share, cfg.TTL, names)
	if err != nil {
		die(err)
	}
	cfg.Share = nil
	st.Mode, st.PID = "local", os.Getpid()
	if err := writeStatus(st); err != nil {
		die(err)
	}
	// The link goes to the caller only; the status file never holds it.
	first := *st
	first.URL = link
	hello.Encode(&first)
	os.Stdout.Close()

	// Withdrawing goes through the server, which refuses once the share has
	// been opened: an opening is never reported as a cancellation.
	withdraw := func() {
		if code, _, err := c.do(context.Background(), "DELETE", "/api/d/"+st.ID, nil, true); err == nil && code == http.StatusNoContent {
			st.State = "cancelled"
		}
	}
	look := func() {
		if state, opened, err := shareState(c); err == nil && state == "opened" {
			st.State, st.Opened = "opened", opened
		}
	}
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	for time.Now().Before(st.Expires) {
		select {
		case <-term:
			withdraw()
		case <-time.After(300 * time.Millisecond):
			if _, err := os.Lstat(cancelPath(st.ID)); err == nil {
				os.Remove(cancelPath(st.ID))
				withdraw()
			}
		}
		look()
		if st.State != "waiting" {
			st.Token = ""
			writeStatus(st)
			if st.State == "opened" {
				time.Sleep(time.Minute) // a second visitor still gets a proper answer for a while
			}
			os.Exit(0)
		}
	}
	if look(); st.State == "waiting" {
		st.State = "expired"
	}
	st.Token = ""
	writeStatus(st)
	os.Exit(0)
}

// waitShare reports on a share: opened, gone, or still waiting at the deadline.
func waitShare(st *Status, deadline time.Time) error {
	for {
		if st.Mode == "relay" && st.State == "waiting" {
			c := newClient(st.Relay)
			c.id = st.ID
			state, opened, err := shareState(c)
			switch {
			case err != nil:
				fmt.Fprintln(os.Stderr, "asksecret: cannot reach relay:", err)
			case state == "opened":
				st.State, st.Opened = "opened", opened
			case state == "gone" && time.Now().Before(st.Expires):
				st.State, st.Error = "lost", "the relay no longer holds this share or any record of it; it was probably restarted, which discards everything it held"
			case state == "gone":
				st.State = "expired"
			}
		} else if st.Mode == "local" && st.State == "waiting" && !alive(st.PID) {
			st.State, st.Error = "expired", "the helper serving it on this machine is no longer running"
		}
		switch st.State {
		case "opened":
			fmt.Println("status: opened")
			fmt.Printf("opened at: %s\n", st.Opened.Local().Format("2006-01-02 15:04:05"))
			fmt.Printf("shared: %s\n", strings.Join(st.Names, ", "))
			fmt.Println("the link no longer works. Ask the recipient to confirm it was they who opened it; if it was not, the value is exposed and must be replaced.")
			os.Remove(statusPath(st.ID))
			return nil
		case "lost":
			fmt.Printf("status: unknown\nreason: %s\n", st.Error)
			fmt.Println("the link no longer works, and whether it was opened before that cannot be told. Ask the recipient; if they did not get the value, share again, and if someone else may have, replace it.")
			os.Remove(statusPath(st.ID))
			return exitError(1)
		case "cancelled":
			fmt.Println("status: cancelled\nthe share was withdrawn before anyone opened it; the link no longer works")
			os.Remove(statusPath(st.ID))
			return exitError(1)
		case "expired":
			if st.Error != "" {
				fmt.Printf("reason: %s\n", st.Error)
			}
			fmt.Println("status: expired\nthe link no longer works and there is no record that it was opened. A relay keeps that record for seven days after the link expires, unless it is restarted; if in doubt, ask the recipient. Share again if still needed.")
			os.Remove(statusPath(st.ID))
			return exitError(1)
		}
		if time.Now().After(deadline) {
			fmt.Printf("status: waiting\nnot opened yet; the link works until %s\nrun the same wait command again to check later\n", st.Expires.Local().Format("2006-01-02 15:04"))
			return exitError(3)
		}
		if st.Mode == "relay" {
			time.Sleep(3 * time.Second)
			continue
		}
		time.Sleep(300 * time.Millisecond)
		cur, err := readStatus(st.ID)
		if err != nil {
			return err
		}
		st = cur
	}
}

// cancelShare withdraws a share so the link stops working.
func cancelShare(st *Status) error {
	if st.Mode == "relay" {
		c := newClient(st.Relay)
		c.id, c.token = st.ID, st.Token
		code, _, err := c.do(context.Background(), "DELETE", "/api/d/"+st.ID, nil, true)
		switch {
		case err != nil:
			return fmt.Errorf("cannot reach relay, so the link may still work: %w", err)
		case code == http.StatusConflict:
			return waitShare(st, time.Now()) // too late to withdraw: it was opened
		case code == http.StatusNotFound:
			return waitShare(st, time.Now()) // already gone: say which way
		case code != http.StatusNoContent:
			return fmt.Errorf("relay answered %d, so the link may still work", code)
		}
	} else {
		if st.State == "waiting" && alive(st.PID) {
			if err := writeFileAtomic(cancelPath(st.ID), nil); err != nil {
				return err
			}
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
				if cur, err := readStatus(st.ID); err == nil && cur.State != "waiting" {
					st = cur
					break
				}
			}
			os.Remove(cancelPath(st.ID))
		}
		if st.State != "cancelled" {
			return waitShare(st, time.Now()) // opened, expired, or the helper is gone
		}
	}
	os.Remove(statusPath(st.ID))
	fmt.Println("status: cancelled\nthe share was withdrawn before anyone opened it; the link no longer works")
	return nil
}

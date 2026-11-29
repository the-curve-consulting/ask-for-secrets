package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"asksecret/internal/relay"
	"asksecret/internal/seal"
	"asksecret/internal/store"
	"asksecret/internal/web"
)

type client struct {
	base, id, token string
	http            *http.Client
}

func (c *client) do(ctx context.Context, method, path string, body []byte, auth bool) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if auth {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, relay.MaxBody+1))
	return res.StatusCode, b, err
}

// verifyAssets compares the relay's markup and scripts with the copies built
// into this binary and returns a warning naming any that differ. Its
// stylesheet overlay and logos are its own. A difference usually means the
// relay runs another version, and sometimes that a proxy rewrites responses,
// so it is reported, not fatal. It is no defence against a relay that sets out
// to deceive: that one could serve the CLI one thing and browsers another.
func verifyAssets(ctx context.Context, c *client) (warning string, err error) {
	var differ []string
	for _, name := range web.Core {
		a := web.Assets[name]
		path := "/" + name
		if name == "index.html" {
			path = "/"
		}
		code, got, err := c.do(ctx, "GET", path, nil, false)
		if err != nil {
			return "", fmt.Errorf("cannot reach relay: %w", err)
		}
		if code != 200 || !bytes.Equal(got, a.Data) {
			differ = append(differ, name)
		}
	}
	if len(differ) > 0 {
		return "the relay's page differs from the one this asksecret version was built with (" + strings.Join(differ, ", ") +
			"). It is probably running another version; if the form reports an error, update asksecret or the relay", nil
	}
	return "", nil
}

func daemon() {
	signal.Ignore(syscall.SIGHUP, syscall.SIGINT)
	hello := json.NewEncoder(os.Stdout)
	die := func(err error) {
		hello.Encode(map[string]string{"err": err.Error()})
		os.Exit(1)
	}
	var cfg daemonConfig
	if err := json.NewDecoder(os.Stdin).Decode(&cfg); err != nil {
		die(err)
	}
	if cfg.Share != nil {
		shareDaemon(&cfg, hello, die)
	}
	key, err := seal.Generate()
	if err != nil {
		die(err)
	}
	linkSecret, salt := seal.NewLink(key.Public())
	id, metaKey, err := seal.DeriveLink(linkSecret)
	// The id is typed back as a command argument, where a leading dash would read as a flag.
	for err == nil && strings.HasPrefix(id, "-") {
		linkSecret, salt = seal.NewLink(key.Public())
		id, metaKey, err = seal.DeriveLink(linkSecret)
	}
	if err != nil {
		die(err)
	}
	var pageWarning string
	c := &client{base: cfg.Relay, id: id, token: seal.RandomID(32), http: &http.Client{
		Timeout: 45 * time.Second,
		// A relay has no reason to send the helper anywhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	ctx := context.Background()

	if cfg.Mode == "local" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			die(err)
		}
		c.base = "http://" + ln.Addr().String()
		go http.Serve(ln, relay.New(relay.Options{AllowedHost: ln.Addr().String(), MaxSessions: 1}))
	} else if pageWarning, err = verifyAssets(ctx, c); err != nil {
		die(err)
	}

	// The description of the request goes to the relay encrypted under a key
	// derived from the link secret, so the link itself can stay short.
	desc, _ := json.Marshal(map[string]any{
		"v": 3, "pk": base64.RawURLEncoding.EncodeToString(key.Public()), "salt": salt,
		"fields": cfg.Fields, "note": cfg.Note, "from": cfg.From,
	})
	meta, err := seal.SealMeta(metaKey, c.id, desc)
	if err != nil {
		die(err)
	}
	authHash := sha256.Sum256([]byte(c.token))
	body, _ := json.Marshal(map[string]any{
		"id": c.id, "auth": base64.RawURLEncoding.EncodeToString(authHash[:]), "ttl": int(cfg.TTL.Seconds()),
		"meta": base64.RawURLEncoding.EncodeToString(meta),
	})
	if code, _, err := c.do(ctx, "POST", "/api/s", body, false); err != nil || code != http.StatusCreated {
		die(fmt.Errorf("relay refused the request (status %d, %v)", code, err))
	}

	st := &Status{
		ID: c.id, State: "waiting", Mode: cfg.Mode, PID: os.Getpid(),
		URL:     c.base + "/#" + linkSecret,
		Expires: time.Now().Add(cfg.TTL),
		Warning: pageWarning,
	}
	for _, f := range cfg.Fields {
		st.Names = append(st.Names, f.Name)
	}
	if cfg.EnvFile != "" {
		st.Dest = cfg.EnvFile + " (dotenv file)"
	} else {
		st.Dest = cfg.Dir + "/<NAME> (one file per secret)"
	}
	if err := writeStatus(st); err != nil {
		die(err)
	}
	hello.Encode(st)
	os.Stdout.Close()

	if cfg.Open {
		if cmd := browserCommand(st.URL); cmd.Start() == nil {
			go cmd.Wait()
		}
	}

	// Cancellation arrives as SIGTERM or as a file left by `asksecret cancel`.
	// It takes the same lock as the code that writes the values, so a request
	// is either cancelled before anything is stored or runs to completion.
	var storing sync.Mutex
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	go func() {
		for stop := false; !stop; {
			select {
			case <-term:
				stop = true
			case <-time.After(200 * time.Millisecond):
				_, err := os.Lstat(cancelPath(c.id))
				stop = err == nil
			}
		}
		storing.Lock()
		os.Remove(cancelPath(c.id))
		c.do(ctx, "DELETE", "/api/s/"+c.id, nil, true)
		st.State = "cancelled"
		writeStatus(st)
		os.Exit(0)
	}()

	finish := func(state, code string, err error) {
		st.State = state
		if err != nil {
			st.Error = err.Error()
		}
		writeStatus(st)
		if cfg.Mode == "local" {
			time.Sleep(4 * time.Second) // let the page see the final state
		}
		os.Exit(0)
	}

	for time.Now().Before(st.Expires) {
		code, wire, err := c.do(ctx, "GET", "/api/s/"+c.id+"/fetch", nil, true)
		switch {
		case err != nil:
			time.Sleep(2 * time.Second)
		case code == http.StatusOK:
			ack := func(ok bool) {
				body, _ := json.Marshal(map[string]bool{"ok": ok})
				c.do(ctx, "POST", "/api/s/"+c.id+"/ack", body, true)
			}
			values, code, werr := receive(key, c.id, wire, &cfg)
			if werr != nil {
				// Not from our form, or tampered with. The relay reopens the
				// session on a negative ack, so keep waiting for the real one.
				ack(false)
				fmt.Fprintf(os.Stderr, "%s %s: ignored a submission: %v\n", time.Now().Format(time.RFC3339), c.id, werr)
				st.Error = "one or more invalid submissions were ignored"
				writeStatus(st)
				continue
			}
			// Values stay in memory until the person who typed them proves it
			// was them, by passing the code from their page back through the chat.
			if !awaitConfirmation(st, code) {
				c.do(ctx, "DELETE", "/api/s/"+c.id, nil, true)
				finish(st.State, "", errors.New(st.Error))
			}
			storing.Lock() // held until exit
			if err := save(&cfg, values); err != nil {
				ack(false)
				finish("failed", "", err)
			}
			ack(true)
			st.Error = ""
			finish("done", "", nil)
		case code == http.StatusNoContent:
		case code == http.StatusNotFound:
			finish("expired", "", nil)
		default:
			time.Sleep(2 * time.Second)
		}
	}
	finish("expired", "", nil)
}

var errRejected = errors.New("rejected")

const (
	confirmWindow   = 10 * time.Minute
	confirmAttempts = 3
)

func digits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// awaitConfirmation waits for `asksecret confirm` to hand over the code shown
// on the submitter's page. The code comes out of the encryption context, so
// the relay cannot compute it, and it is never written to the status file: the
// only way to learn it is from the person who submitted. On failure it
// sets st.State and st.Error and returns false.
func awaitConfirmation(st *Status, code string) bool {
	st.State, st.Error = "confirm", ""
	writeStatus(st)
	deadline := time.Now().Add(confirmWindow)
	for time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		b, err := os.ReadFile(confirmPath(st.ID))
		if err != nil {
			continue
		}
		os.Remove(confirmPath(st.ID))
		if len(digits(string(b))) != 6 {
			continue // not a code: costs no attempt
		}
		if subtle.ConstantTimeCompare([]byte(digits(string(b))), []byte(digits(code))) == 1 {
			return true
		}
		st.Attempts++
		if st.Attempts >= confirmAttempts {
			st.State, st.Error = "failed", "the confirmation code was wrong too many times"
			return false
		}
		writeStatus(st)
	}
	st.State, st.Error = "expired", "no confirmation code was given in time"
	return false
}

// receive decrypts and validates. The plaintext goes no further than save.
func receive(key *seal.Key, id string, wire []byte, cfg *daemonConfig) (map[string]string, string, error) {
	plain, code, err := key.Open(id, wire)
	if err != nil {
		return nil, "", fmt.Errorf("%w: could not be decrypted with this request's key", errRejected)
	}
	var values map[string]string
	if err := json.Unmarshal(plain, &values); err != nil {
		return nil, "", fmt.Errorf("%w: not in the expected format", errRejected)
	}
	var want, got []string
	for _, f := range cfg.Fields {
		want = append(want, f.Name)
	}
	for n := range values {
		got = append(got, n)
	}
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(want, ",") != strings.Join(got, ",") {
		return nil, "", fmt.Errorf("%w: did not contain exactly the requested names", errRejected)
	}
	return values, code, nil
}

func save(cfg *daemonConfig, values map[string]string) error {
	if cfg.EnvFile != "" {
		return store.UpsertEnv(cfg.EnvFile, values)
	}
	return store.WriteDir(cfg.Dir, values)
}

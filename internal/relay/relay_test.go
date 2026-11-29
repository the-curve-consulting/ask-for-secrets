package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"asksecret/internal/seal"
)

type tc struct {
	t   *testing.T
	url string
}

func (c tc) do(method, path, token string, body []byte) (int, []byte) {
	req, _ := http.NewRequest(method, c.url+path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func (c tc) create(id, token string) int {
	h := sha256.Sum256([]byte(token))
	body, _ := json.Marshal(map[string]any{"id": id, "auth": base64.RawURLEncoding.EncodeToString(h[:]), "ttl": 60})
	code, _ := c.do("POST", "/api/s", "", body)
	return code
}

func TestSessionLifecycle(t *testing.T) {
	ts := httptest.NewServer(New(Options{}))
	defer ts.Close()
	c := tc{t, ts.URL}
	id, token := seal.RandomID(16), seal.RandomID(32)
	key, _ := seal.Generate()

	if code := c.create(id, token); code != 201 {
		t.Fatalf("create = %d", code)
	}
	if code := c.create(id, token); code != 409 {
		t.Fatalf("duplicate create = %d", code)
	}
	if code, _ := c.do("GET", "/api/s/"+id+"/fetch", "wrong", nil); code != 404 {
		t.Fatalf("fetch with wrong token = %d", code)
	}
	wire, sentCode, _ := seal.SealTo(key.Public(), id, []byte(`{"A":"secret"}`))
	other, otherCode, _ := seal.SealTo(key.Public(), id, []byte(`{"A":"secret"}`))
	if code, _ := c.do("POST", "/api/s/"+id+"/submit", "", wire); code != 204 {
		t.Fatalf("submit = %d", code)
	}
	// The same bytes again are accepted (a retry after a lost reply); different ones are not.
	if code, _ := c.do("POST", "/api/s/"+id+"/submit", "", wire); code != 204 {
		t.Fatalf("repeat of the same submission = %d", code)
	}
	if code, _ := c.do("POST", "/api/s/"+id+"/submit", "", other); code != 409 {
		t.Fatalf("second submit = %d", code)
	}
	// A rejected submission reopens the session for the real one.
	if code, _ := c.do("POST", "/api/s/"+id+"/ack", token, []byte(`{"ok":false}`)); code != 204 {
		t.Fatalf("negative ack = %d", code)
	}
	if code, _ := c.do("POST", "/api/s/"+id+"/submit", "", wire); code != 204 {
		t.Fatalf("submit after rejection = %d", code)
	}
	code, got := c.do("GET", "/api/s/"+id+"/fetch", token, nil)
	if code != 200 || !bytes.Equal(got, wire) {
		t.Fatalf("fetch = %d", code)
	}
	plain, gotCode, err := key.Open(id, got)
	if err != nil || string(plain) != `{"A":"secret"}` {
		t.Fatalf("open: %v", err)
	}
	// Both ends derive the same code, and a different message to the same key gives another.
	if gotCode != sentCode || len(gotCode) != 7 || gotCode == otherCode {
		t.Fatalf("codes: sender %s, receiver %s, other message %s", sentCode, gotCode, otherCode)
	}
	if _, _, err := key.Open(seal.RandomID(16), got); err == nil {
		t.Fatal("ciphertext opened under a different session id")
	}
	if code, _ := c.do("POST", "/api/s/"+id+"/ack", "", []byte(`{"ok":true}`)); code != 404 {
		t.Fatalf("unauthenticated ack = %d", code)
	}
	// A page waiting on the current state hears of the change at once.
	woke := make(chan string, 1)
	go func() {
		_, b := c.do("GET", "/api/s/"+id+"/status?wait=submitted", "", nil)
		woke <- string(b)
	}()
	time.Sleep(100 * time.Millisecond)
	select {
	case b := <-woke:
		t.Fatalf("status returned before the state changed: %s", b)
	default:
	}
	// Held-open calls per session are capped.
	for i := 0; i < maxWaiters-1; i++ {
		go c.do("GET", "/api/s/"+id+"/status?wait=submitted", "", nil)
	}
	time.Sleep(100 * time.Millisecond)
	if code, _ := c.do("GET", "/api/s/"+id+"/status?wait=submitted", "", nil); code != 429 {
		t.Fatalf("waiter over the cap = %d", code)
	}
	if code, _ := c.do("POST", "/api/s/"+id+"/ack", token, []byte(`{"ok":true}`)); code != 204 {
		t.Fatalf("ack = %d", code)
	}
	select {
	case b := <-woke:
		if !strings.Contains(b, "delivered") {
			t.Fatalf("woken with %s", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiting status call was not woken by the state change")
	}
	if _, b := c.do("GET", "/api/s/"+id+"/status", "", nil); !strings.Contains(string(b), "delivered") {
		t.Fatalf("status = %s", b)
	}
	if code, _ := c.do("POST", "/api/s/"+id+"/submit", "", bytes.Repeat([]byte{1}, MaxBody+1)); code == 204 {
		t.Fatal("oversized body accepted")
	}
}

func TestHostCheckAndLimits(t *testing.T) {
	ts := httptest.NewServer(New(Options{AllowedHost: "127.0.0.1:1", MaxSessions: 1}))
	defer ts.Close()
	if code, _ := (tc{t, ts.URL}).do("GET", "/", "", nil); code != 403 {
		t.Fatalf("wrong host = %d", code)
	}
	ts2 := httptest.NewServer(New(Options{MaxSessions: 1}))
	defer ts2.Close()
	c := tc{t, ts2.URL}
	if c.create(seal.RandomID(16), "t") != 201 || c.create(seal.RandomID(16), "t") != 503 {
		t.Fatal("session cap not enforced")
	}
	ts3 := httptest.NewServer(New(Options{MaxPerIP: 2}))
	defer ts3.Close()
	c3 := tc{t, ts3.URL}
	if c3.create(seal.RandomID(16), "t") != 201 || c3.create(seal.RandomID(16), "t") != 201 || c3.create(seal.RandomID(16), "t") != 503 {
		t.Fatal("per-IP session cap not enforced")
	}
	if code, _ := c.do("POST", "/api/s", "", []byte(`{"id":"../x","auth":"","ttl":60}`)); code != 400 {
		t.Fatalf("bad id = %d", code)
	}
}

// The browser's hpke.js must produce what Go's crypto/hpke opens.
func TestBrowserHPKEInterop(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	ts := httptest.NewServer(New(Options{}))
	defer ts.Close()
	c := tc{t, ts.URL}
	token := seal.RandomID(32)
	key, _ := seal.Generate()
	secret, salt := seal.NewLink(key.Public())
	id, metaKey, _ := seal.DeriveLink(secret)
	desc, _ := json.Marshal(map[string]any{"v": 3, "pk": base64.RawURLEncoding.EncodeToString(key.Public()), "salt": salt})
	meta, _ := seal.SealMeta(metaKey, id, desc)
	h := sha256.Sum256([]byte(token))
	body, _ := json.Marshal(map[string]any{"id": id, "auth": base64.RawURLEncoding.EncodeToString(h[:]), "ttl": 60, "meta": base64.RawURLEncoding.EncodeToString(meta)})
	if code, _ := c.do("POST", "/api/s", "", body); code != 201 {
		t.Fatalf("create with meta = %d", code)
	}
	if code, got := c.do("GET", "/api/s/"+id+"/meta", "", nil); code != 200 || !bytes.Equal(got, meta) {
		t.Fatalf("meta = %d", code)
	}
	url := ts.URL + "/#" + secret
	out, err := exec.Command(node, "../../test/submit.mjs", "../web/static/hpke.js", url, "K=välue ✓").CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	_, wire := c.do("GET", "/api/s/"+id+"/fetch", token, nil)
	plain, code, err := key.Open(id, wire)
	if err != nil {
		t.Fatalf("Go could not open what hpke.js sealed: %v", err)
	}
	if !strings.Contains(string(out), "code "+code+"\n") {
		t.Fatalf("hpke.js and Go disagree on the confirmation code: Go %s, node said:\n%s", code, out)
	}

	// A link holder who registers the same id with a key of their own is refused by the page.
	c.do("DELETE", "/api/s/"+id, token, nil)
	evil, _ := seal.Generate()
	desc, _ = json.Marshal(map[string]any{"v": 3, "pk": base64.RawURLEncoding.EncodeToString(evil.Public()), "salt": salt})
	meta, _ = seal.SealMeta(metaKey, id, desc)
	body, _ = json.Marshal(map[string]any{"id": id, "auth": base64.RawURLEncoding.EncodeToString(h[:]), "ttl": 60, "meta": base64.RawURLEncoding.EncodeToString(meta)})
	if code, _ := c.do("POST", "/api/s", "", body); code != 201 {
		t.Fatalf("re-create = %d", code)
	}
	out, err = exec.Command(node, "../../test/submit.mjs", "../web/static/hpke.js", url, "K=x").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "does not match the link") {
		t.Fatalf("a substituted public key was accepted:\n%s", out)
	}
	var v map[string]string
	if json.Unmarshal(plain, &v) != nil || v["K"] != "välue ✓" {
		t.Fatalf("plaintext = %q", plain)
	}
	if len(plain)%256 != 0 {
		t.Fatalf("plaintext not padded: %d bytes", len(plain))
	}
}

func TestForwardedForAndByteBudget(t *testing.T) {
	s := New(Options{TrustProxy: true, MaxBytes: 300})
	for _, tc := range []struct {
		lines []string
		want  string
	}{
		{[]string{"garbage-1", "203.0.113.9"}, "203.0.113.9"},
		{[]string{"1.2.3.4, 203.0.113.9"}, "203.0.113.9"},
		{[]string{"1.2.3.4, 203.0.113.9:4711"}, "203.0.113.9"},
		{[]string{"not an address"}, "192.0.2.1"},
		{nil, "192.0.2.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		for _, l := range tc.lines {
			r.Header.Add("X-Forwarded-For", l)
		}
		if got := s.clientIP(r); got != tc.want {
			t.Errorf("clientIP(%q) = %s, want %s", tc.lines, got, tc.want)
		}
	}

	ts := httptest.NewServer(s)
	defer ts.Close()
	c := tc{t, ts.URL}
	mk := func(id string) int {
		h := sha256.Sum256([]byte("t"))
		body, _ := json.Marshal(map[string]any{"id": id, "auth": base64.RawURLEncoding.EncodeToString(h[:]), "ttl": 60,
			"meta": base64.RawURLEncoding.EncodeToString(make([]byte, 200))})
		code, _ := c.do("POST", "/api/s", "", body)
		return code
	}
	a := seal.RandomID(16)
	if mk(a) != 201 || mk(seal.RandomID(16)) != 503 {
		t.Fatal("byte budget not enforced on create")
	}
	if code, _ := c.do("POST", "/api/s/"+a+"/submit", "", make([]byte, 200)); code != 503 {
		t.Fatalf("submit over the byte budget = %d", code)
	}
	if code, _ := c.do("DELETE", "/api/s/"+a, "t", nil); code != 204 || mk(seal.RandomID(16)) != 201 {
		t.Fatal("bytes not released when a session is dropped")
	}
}

func TestShareOpensOnce(t *testing.T) {
	ts := httptest.NewServer(New(Options{}))
	defer ts.Close()
	c := tc{t, ts.URL}
	id, token := seal.RandomID(16), seal.RandomID(32)
	h := sha256.Sum256([]byte(token))
	post := func(id string, ttl int) int {
		body, _ := json.Marshal(map[string]any{"id": id, "auth": base64.RawURLEncoding.EncodeToString(h[:]), "ttl": ttl,
			"blob": base64.RawURLEncoding.EncodeToString([]byte("sealed"))})
		code, _ := c.do("POST", "/api/d", "", body)
		return code
	}
	if code := post(id, int(MaxShareTTL.Seconds())+1); code != 422 {
		t.Fatalf("over-long share = %d", code)
	}
	if code := post(id, 3600); code != 201 {
		t.Fatalf("create = %d", code)
	}
	// The request endpoints must not see a share, or /meta would hand it out unopened.
	for _, p := range []string{"/meta", "/status"} {
		if code, _ := c.do("GET", "/api/s/"+id+p, "", nil); code != 404 {
			t.Fatalf("request endpoint %s on a share = %d", p, code)
		}
	}
	if code, _ := c.do("DELETE", "/api/s/"+id, token, nil); code != 404 {
		t.Fatalf("request cancel on a share = %d", code)
	}
	if code, b := c.do("GET", "/api/d/"+id, "", nil); code != 200 || !strings.Contains(string(b), `"waiting"`) {
		t.Fatalf("status = %d %s", code, b)
	}
	if code, b := c.do("POST", "/api/d/"+id+"/open", "", nil); code != 200 || string(b) != "sealed" {
		t.Fatalf("open = %d %q", code, b)
	}
	if code, b := c.do("POST", "/api/d/"+id+"/open", "", nil); code != 410 || strings.Contains(string(b), "sealed") {
		t.Fatalf("second open = %d %q", code, b)
	}
	if code, b := c.do("GET", "/api/d/"+id, "", nil); code != 200 || !strings.Contains(string(b), `"opened"`) {
		t.Fatalf("status after open = %d %s", code, b)
	}
	// An opened share cannot be withdrawn: its creator must hear that it was read.
	if code, _ := c.do("DELETE", "/api/d/"+id, token, nil); code != 409 {
		t.Fatalf("cancel after open = %d", code)
	}
	if code, b := c.do("GET", "/api/d/"+id, "", nil); code != 200 || !strings.Contains(string(b), `"opened"`) {
		t.Fatalf("status after refused cancel = %d %s", code, b)
	}
	if code := post(id, 60); code != 409 {
		t.Fatalf("re-creating an opened share = %d", code)
	}

	// Withdrawing needs the creator's token, and then the share is gone.
	id2 := seal.RandomID(16)
	post(id2, 60)
	if code, _ := c.do("DELETE", "/api/d/"+id2, "wrong", nil); code != 404 {
		t.Fatalf("cancel with wrong token = %d", code)
	}
	if code, _ := c.do("DELETE", "/api/d/"+id2, token, nil); code != 204 {
		t.Fatalf("cancel = %d", code)
	}
	if code, _ := c.do("POST", "/api/d/"+id2+"/open", "", nil); code != 404 {
		t.Fatalf("open after cancel = %d", code)
	}
}

func TestSharesLeaveRoomForRequests(t *testing.T) {
	srv := New(Options{MaxSessions: 4, MaxPerIP: 3, MaxShareTTL: time.Hour})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := tc{t, ts.URL}
	token := seal.RandomID(32)
	h := sha256.Sum256([]byte(token))
	post := func(id string, ttl int) int {
		body, _ := json.Marshal(map[string]any{"id": id, "auth": base64.RawURLEncoding.EncodeToString(h[:]), "ttl": ttl,
			"blob": base64.RawURLEncoding.EncodeToString([]byte("sealed"))})
		code, _ := c.do("POST", "/api/d", "", body)
		return code
	}
	if code := post(seal.RandomID(16), 7200); code != 422 {
		t.Fatalf("share longer than this relay allows = %d", code)
	}
	a, b := seal.RandomID(16), seal.RandomID(16)
	if post(a, 60) != 201 || post(b, 60) != 201 {
		t.Fatal("two shares should fit")
	}
	if code := post(seal.RandomID(16), 60); code != 503 {
		t.Fatalf("share beyond half the slots = %d", code)
	}
	// Opening frees the slot and the per-client count; only a tombstone stays.
	for _, id := range []string{a, b} {
		if code, _ := c.do("POST", "/api/d/"+id+"/open", "", nil); code != 200 {
			t.Fatalf("open = %d", code)
		}
	}
	for i := 0; i < 3; i++ {
		if code := c.create(seal.RandomID(16), token); code != 201 {
			t.Fatalf("request %d after opened shares = %d", i, code)
		}
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.shares != 0 || srv.shareBytes != 0 || srv.used != 0 || len(srv.tombs) != 2 {
		t.Fatalf("accounting: shares=%d shareBytes=%d used=%d tombs=%d", srv.shares, srv.shareBytes, srv.used, len(srv.tombs))
	}
}

// Package relay is a blind, in-memory mailbox for one encrypted message per session.
//
// It never receives a key, a field name or plaintext. It stores two opaque
// blobs per session: the request description, encrypted under a key derived
// from the link fragment, and the answer, HPKE ciphertext that only the
// requesting CLI process can open. Nothing is written to disk and request
// bodies are never logged.
package relay

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"asksecret/internal/web"
)

const (
	MaxBody = 64 << 10
	MaxMeta = 8 << 10
	MaxTTL  = 30 * time.Minute
	// MaxShareTTL is how long a one-time share may wait to be opened.
	MaxShareTTL = 7 * 24 * time.Hour
	longPoll    = 25 * time.Second
	maxWaiters  = 8 // held-open status calls per session; real use is one per open tab
	stateWait   = "waiting"
	stateSubmit = "submitted"
	stateDone   = "delivered"
	stateOpened = "opened"
)

var idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

type Options struct {
	// AllowedHost, if set, is the only Host header accepted (local mode: defeats DNS rebinding).
	AllowedHost string
	// MaxSessions caps concurrent sessions (0 = 10000).
	MaxSessions int
	// MaxPerIP caps concurrent sessions per client (0 = unlimited). IPv6 clients are counted per /64.
	MaxPerIP int
	// PerIPPerMinute caps session creations and submissions per client IP (0 = unlimited).
	PerIPPerMinute int
	// TrustProxy takes the client IP from the last X-Forwarded-For hop.
	TrustProxy bool
	// Brand replaces the default look: file name (one of web.Brand) to contents.
	Brand map[string][]byte
	// MaxBytes caps the total size of stored descriptions and answers (0 = 32 MiB).
	MaxBytes int
	// MaxShareTTL is the longest a one-time share may wait (0 or more than MaxShareTTL = MaxShareTTL).
	MaxShareTTL time.Duration
}

type session struct {
	authHash [32]byte
	meta     []byte // encrypted request description, opaque to the relay
	ip       string
	expires  time.Time
	state    string
	body     []byte
	ready    chan struct{} // closed on submit
	changed  chan struct{} // closed and replaced on every state change
	waiters  int
	share    bool // a one-time share: meta is the sealed secret, handed out once
}

type Server struct {
	opt  Options
	mu   sync.Mutex
	sess map[string]*session
	hits map[string]int
	open map[string]int
	used int // bytes of meta and body currently held
	// Shares are counted on their own as well, and leave a tombstone when opened.
	shares     int
	shareBytes int
	tombs      map[string]tomb
	tombOrder  []string
	win        time.Time
	mux        *http.ServeMux
}

func New(opt Options) *Server {
	if opt.MaxSessions == 0 {
		opt.MaxSessions = 10000
	}
	if opt.MaxBytes == 0 {
		opt.MaxBytes = 32 << 20
	}
	s := &Server{opt: opt, sess: map[string]*session{}, hits: map[string]int{}, open: map[string]int{}, tombs: map[string]tomb{}, win: time.Now(), mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /api/s", s.create)
	s.mux.HandleFunc("POST /api/s/{id}/submit", s.submit)
	s.mux.HandleFunc("GET /api/s/{id}/meta", s.meta)
	s.mux.HandleFunc("GET /api/s/{id}/status", s.status)
	s.mux.HandleFunc("GET /api/s/{id}/fetch", s.fetch)
	s.mux.HandleFunc("POST /api/s/{id}/ack", s.ack)
	s.mux.HandleFunc("DELETE /api/s/{id}", s.cancel)
	s.mux.HandleFunc("POST /api/d", s.shareCreate)
	s.mux.HandleFunc("GET /api/d/{id}", s.shareStatus)
	s.mux.HandleFunc("POST /api/d/{id}/open", s.shareOpen)
	s.mux.HandleFunc("DELETE /api/d/{id}", s.shareCancel)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	s.mux.HandleFunc("GET /", s.static)
	go s.janitor()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.opt.AllowedHost != "" && r.Host != s.opt.AllowedHost {
		http.Error(w, "bad host", http.StatusForbidden)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	a, ok := web.Assets[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", a.ContentType)
	if b, ok := s.opt.Brand[name]; ok {
		w.Write(b)
		return
	}
	w.Write(a.Data)
}

func (s *Server) janitor() {
	for range time.Tick(15 * time.Second) {
		now := time.Now()
		s.mu.Lock()
		for id, x := range s.sess {
			if now.After(x.expires) {
				s.drop(id, x)
			}
		}
		for len(s.tombOrder) > 0 {
			id := s.tombOrder[0]
			if t, ok := s.tombs[id]; ok && now.Before(t.expires) {
				break
			}
			delete(s.tombs, id)
			s.tombOrder = s.tombOrder[1:]
		}
		s.mu.Unlock()
	}
}

// setState must be called with s.mu held. It wakes pages waiting on /status.
func (x *session) setState(state string) {
	x.state = state
	close(x.changed)
	x.changed = make(chan struct{})
}

// drop must be called with s.mu held.
func (s *Server) drop(id string, x *session) {
	close(x.changed)
	x.changed = make(chan struct{})
	s.used -= len(x.meta) + len(x.body)
	wipe(x.body)
	x.body = nil
	if x.share {
		s.shares--
		s.shareBytes -= len(x.meta)
		wipe(x.meta)
		x.meta = nil
	}
	delete(s.sess, id)
	if s.open[x.ip]--; s.open[x.ip] <= 0 {
		delete(s.open, x.ip)
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.opt.TrustProxy {
		// A proxy may append to the header or add a line of its own, so take
		// the last element of all lines. Anything that is not an address
		// falls back to the peer, so it cannot be used to mint fresh buckets.
		parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		last := strings.TrimSpace(parts[len(parts)-1])
		if h, _, err := net.SplitHostPort(last); err == nil {
			last = h
		}
		if ip := net.ParseIP(strings.Trim(last, "[]")); ip != nil {
			return ip.String()
		}
	}
	return host
}

// clientKey is the rate-limit bucket: the address, or the /64 for IPv6.
func (s *Server) clientKey(r *http.Request) string {
	raw := s.clientIP(r)
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() != nil {
		return raw
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// limited must be called with s.mu held.
func (s *Server) limited(r *http.Request) bool {
	if s.opt.PerIPPerMinute == 0 {
		return false
	}
	if time.Since(s.win) > time.Minute {
		s.hits, s.win = map[string]int{}, time.Now()
	}
	ip := s.clientKey(r)
	s.hits[ip]++
	return s.hits[ip] > s.opt.PerIPPerMinute
}

// get returns a live request session. Shares are invisible here, so the
// request endpoints can never hand out a share's contents.
func (s *Server) get(r *http.Request) *session {
	x := s.sess[r.PathValue("id")]
	if x == nil || x.share || time.Now().After(x.expires) {
		return nil
	}
	return x
}

func (s *Server) getShare(r *http.Request) *session {
	x := s.sess[r.PathValue("id")]
	if x == nil || !x.share || time.Now().After(x.expires) {
		return nil
	}
	return x
}

func (s *Server) authed(r *http.Request, x *session) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	h := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(h[:], x.authHash[:]) == 1
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string `json:"id"`
		Auth string `json:"auth"` // base64url(sha256(fetch token))
		TTL  int    `json:"ttl"`  // seconds
		Meta string `json:"meta"` // base64url(encrypted request description)
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*MaxMeta)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	auth, err := base64.RawURLEncoding.DecodeString(req.Auth)
	ttl := time.Duration(req.TTL) * time.Second
	meta, merr := base64.RawURLEncoding.DecodeString(req.Meta)
	if err != nil || merr != nil || len(meta) > MaxMeta || len(auth) != 32 || !idRe.MatchString(req.ID) || ttl <= 0 || ttl > MaxTTL {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limited(r) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	ip := s.clientKey(r)
	if len(s.sess) >= s.opt.MaxSessions || s.used+len(meta) > s.opt.MaxBytes || (s.opt.MaxPerIP > 0 && s.open[ip] >= s.opt.MaxPerIP) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	if _, dup := s.sess[req.ID]; dup {
		http.Error(w, "exists", http.StatusConflict)
		return
	}
	x := &session{meta: meta, ip: ip, expires: time.Now().Add(ttl), state: stateWait, ready: make(chan struct{}), changed: make(chan struct{})}
	s.open[ip]++
	s.used += len(meta)
	copy(x.authHash[:], auth)
	s.sess[req.ID] = x
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil || len(body) == 0 {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limited(r) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	x := s.get(r)
	if x == nil {
		http.Error(w, "unknown or expired session", http.StatusNotFound)
		return
	}
	if x.state == stateSubmit && subtle.ConstantTimeCompare(body, x.body) == 1 {
		// The same bytes again: the sender did not see our first reply.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if x.state != stateWait {
		http.Error(w, "already submitted", http.StatusConflict)
		return
	}
	if s.used+len(body) > s.opt.MaxBytes {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.used += len(body)
	x.body = body
	x.setState(stateSubmit)
	close(x.ready)
	w.WriteHeader(http.StatusNoContent)
}

// meta serves the encrypted request description to the page.
func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	x := s.get(r)
	s.mu.Unlock()
	if x == nil || len(x.meta) == 0 {
		http.Error(w, "unknown or expired session", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(x.meta)
}

// status reports the session state. With ?wait=STATE it holds the request
// open while the state is still STATE, so the page hears of a change at once.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	x := s.get(r)
	var state string
	var changed chan struct{}
	wait := false
	if x != nil {
		state, changed = x.state, x.changed
		if wait = r.URL.Query().Get("wait") == state; wait {
			if x.waiters >= maxWaiters {
				s.mu.Unlock()
				http.Error(w, "too many waiters", http.StatusTooManyRequests)
				return
			}
			x.waiters++
		}
	}
	s.mu.Unlock()

	if wait {
		select {
		case <-changed:
		case <-time.After(longPoll):
		case <-r.Context().Done():
		}
		s.mu.Lock()
		x.waiters--
		if r.Context().Err() != nil {
			s.mu.Unlock()
			return
		}
		if s.sess[id] != x || time.Now().After(x.expires) {
			x = nil
		} else {
			state = x.state
		}
		s.mu.Unlock()
	}
	if x == nil {
		http.Error(w, "unknown or expired session", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"state": state})
}

// fetch long-polls for the ciphertext. It stays fetchable until acked.
func (s *Server) fetch(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	x := s.get(r)
	if x == nil || !s.authed(r, x) {
		s.mu.Unlock()
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	ready := x.ready
	s.mu.Unlock()

	select {
	case <-ready:
	case <-time.After(longPoll):
	case <-r.Context().Done():
		return
	}

	s.mu.Lock()
	var body []byte
	if s.sess[r.PathValue("id")] == x && x.state == stateSubmit {
		body = append(body, x.body...)
	}
	s.mu.Unlock()
	if body == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(body)
}

// ack records the CLI's verdict and erases the ciphertext. A rejected
// submission (undecryptable, or not what was asked for) reopens the session,
// so junk posted by someone who saw the link cannot use the request up.
func (s *Server) ack(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OK bool `json:"ok"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.get(r)
	if x == nil || !s.authed(r, x) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if x.state != stateSubmit {
		http.Error(w, "nothing to ack", http.StatusConflict)
		return
	}
	s.used -= len(x.body)
	wipe(x.body)
	x.body = nil
	if req.OK {
		x.setState(stateDone)
	} else {
		x.ready = make(chan struct{})
		x.setState(stateWait)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) cancel(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.get(r)
	if x == nil || !s.authed(r, x) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.drop(r.PathValue("id"), x)
	w.WriteHeader(http.StatusNoContent)
}

// A share is the other direction: the CLI leaves one sealed message, and the
// first browser to ask for it gets it. The relay erases it in the same step
// and keeps only the fact and time of the opening (a tombstone), so a second
// visitor is told it has gone and the sender can see it was read. Shares may
// take at most half of the session slots and half of the byte budget, so
// long-lived shares cannot crowd out requests.

type tomb struct {
	opened  time.Time
	expires time.Time
}

func (s *Server) shareTTL() time.Duration {
	if s.opt.MaxShareTTL > 0 && s.opt.MaxShareTTL < MaxShareTTL {
		return s.opt.MaxShareTTL
	}
	return MaxShareTTL
}

// entomb must be called with s.mu held. The oldest tombstones make way when
// there are too many, so opening shares cannot grow memory without bound.
func (s *Server) entomb(id string, t tomb) {
	for len(s.tombs) >= 5*s.opt.MaxSessions && len(s.tombOrder) > 0 {
		delete(s.tombs, s.tombOrder[0])
		s.tombOrder = s.tombOrder[1:]
	}
	s.tombs[id] = t
	s.tombOrder = append(s.tombOrder, id)
}

func (s *Server) shareCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string `json:"id"`
		Auth string `json:"auth"` // base64url(sha256(owner token))
		TTL  int    `json:"ttl"`  // seconds
		Blob string `json:"blob"` // base64url(sealed secret)
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*MaxBody)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	auth, err := base64.RawURLEncoding.DecodeString(req.Auth)
	ttl := time.Duration(req.TTL) * time.Second
	blob, berr := base64.RawURLEncoding.DecodeString(req.Blob)
	if err != nil || berr != nil || len(blob) == 0 || len(blob) > MaxBody || len(auth) != 32 || !idRe.MatchString(req.ID) || ttl <= 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if ttl > s.shareTTL() {
		http.Error(w, "this relay keeps a share for at most "+s.shareTTL().String(), http.StatusUnprocessableEntity)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limited(r) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	ip := s.clientKey(r)
	if s.shares >= (s.opt.MaxSessions+1)/2 || len(s.sess) >= s.opt.MaxSessions || s.shareBytes+len(blob) > s.opt.MaxBytes/2 ||
		s.used+len(blob) > s.opt.MaxBytes || (s.opt.MaxPerIP > 0 && s.open[ip] >= s.opt.MaxPerIP) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	_, dup := s.sess[req.ID]
	if _, was := s.tombs[req.ID]; dup || was {
		http.Error(w, "exists", http.StatusConflict)
		return
	}
	x := &session{share: true, meta: blob, ip: ip, expires: time.Now().Add(ttl), state: stateWait, ready: make(chan struct{}), changed: make(chan struct{})}
	s.open[ip]++
	s.used += len(blob)
	s.shares++
	s.shareBytes += len(blob)
	copy(x.authHash[:], auth)
	s.sess[req.ID] = x
	w.WriteHeader(http.StatusCreated)
}

// shareStatus says whether a share is still unopened. It changes nothing.
func (s *Server) shareStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	x := s.getShare(r)
	t, was := s.tombs[r.PathValue("id")]
	s.mu.Unlock()
	out := map[string]any{"state": stateWait}
	switch {
	case x != nil:
	case was && time.Now().Before(t.expires):
		out["state"], out["opened"] = stateOpened, t.opened.Unix()
	default:
		http.Error(w, "unknown or expired share", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// shareOpen hands the sealed secret to the first caller and erases it.
func (s *Server) shareOpen(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	if s.limited(r) {
		s.mu.Unlock()
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	x := s.getShare(r)
	if x == nil {
		_, was := s.tombs[id]
		s.mu.Unlock()
		if was {
			http.Error(w, "already opened", http.StatusGone)
			return
		}
		http.Error(w, "unknown or expired share", http.StatusNotFound)
		return
	}
	blob := append([]byte(nil), x.meta...)
	// The record of the opening outlives the link, so a sender who checks late still learns of it.
	s.entomb(id, tomb{opened: time.Now(), expires: x.expires.Add(MaxShareTTL)})
	s.drop(id, x)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(blob)
}

// shareCancel withdraws an unopened share. Only its creator can. Once a share
// has been opened it answers 409, so the creator is never told that a value
// somebody has already read was safely withdrawn.
func (s *Server) shareCancel(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.getShare(r)
	if x == nil {
		if _, was := s.tombs[r.PathValue("id")]; was {
			http.Error(w, "already opened", http.StatusConflict)
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.authed(r, x) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.drop(r.PathValue("id"), x)
	w.WriteHeader(http.StatusNoContent)
}

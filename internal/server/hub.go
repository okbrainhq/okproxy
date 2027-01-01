package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/wire"
)

// Refusals. A dual client reads them in the INIT answer.
const (
	refusedRevoked       = "revoked"
	refusedExpired       = "expired"
	refusedUnknown       = "unknown"        // a credential or a domain that is not in the registry
	refusedDomainActive  = "domain-active"  // another credential serves the domain
	refusedSessionActive = "session-active" // this credential has a live session that the lane does not fit
	refusedLimit         = "limit"
)

const (
	maxWebSockets = 50 // per session
	// probeTimeout is how long the lanes of an older session have to answer a
	// PING before a new session of the same client replaces it.
	probeTimeout = 2 * time.Second
)

// credential is an authenticated client certificate.
type credential struct {
	key      string // "dual:<hex>" or "legacy:<decimal>", so serials of the two CAs cannot collide
	name     string
	serial   string   // as told to the client
	domains  []string // in the certificate, normalized
	notAfter time.Time
	peer     *dualauth.Peer // nil for a legacy client
}

func (c *credential) dual() bool { return c.peer != nil }

func dualCredential(p *dualauth.Peer) *credential {
	return &credential{key: dualKey(p.Serial), name: p.Name, serial: p.Serial, domains: p.Domains, notAfter: p.NotAfter, peer: p}
}

func dualKey(serial string) string { return "dual:" + serial }

// hub knows who may serve which domain and who does so now. The registry, the
// sessions and the routes change under one mutex, so a credential that was
// revoked cannot slip in between two checks.
//
// Lock order: hub.mu, session.mu, then the mutex inside package wire.
type hub struct {
	log          *slog.Logger
	limits       wire.Limits
	recycleAfter int // streams of a session before it is replaced at an idle moment
	pingInterval time.Duration
	pongTimeout  time.Duration
	dirty        chan struct{} // capacity 1; the status changed
	wg           sync.WaitGroup

	mu          sync.Mutex
	closed      bool
	registry    *pki.Registry
	registryErr error        // why the last reload failed
	legacy      *legacyTrust // nil without a legacy directory
	legacyErr   error
	sessions    map[string]*session // by credential key
	routes      map[string]*session // by domain
	pending     map[string]int      // authenticated connections that are not lanes yet, by credential key
	handover    map[string]*handover
}

// handover is a domain that passes between its owner and a legacy client.
type handover struct {
	last      *credential // who served it last
	takeovers int
	at        time.Time
}

func newHub(registry *pki.Registry, legacy *legacyTrust, c *Config, log *slog.Logger) *hub {
	h := &hub{
		log:          log,
		limits:       wire.Limits{MaxStreams: c.MaxStreams, WriteTimeout: c.KeepAliveTimeout, MaxSessionStreams: 65536},
		recycleAfter: 65536 / 8 * 7,
		pingInterval: c.KeepAliveInterval,
		pongTimeout:  c.KeepAliveTimeout,
		dirty:        make(chan struct{}, 1),
		registry:     registry,
		legacy:       legacy,
		sessions:     map[string]*session{},
		routes:       map[string]*session{},
		pending:      map[string]int{},
		handover:     map[string]*handover{},
	}
	for _, d := range c.LegacyHandover {
		h.handover[d] = &handover{}
	}
	return h
}

// authorize is the dualauth callback. It lets a revoked or expired identity
// pass, so that the client can be told why it is refused; standing keeps it out.
func (h *hub) authorize(p *dualauth.Peer) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.listed(p) {
		return errors.New("not in the registry")
	}
	return nil
}

// reserve counts a connection against the lane limit of its credential until
// release is called.
func (h *hub) reserve(c *credential) (release func(), ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.pending[c.key]
	if s := h.sessions[c.key]; s != nil {
		n += len(s.lanes)
	}
	if n >= wire.MaxLanes {
		return nil, false
	}
	h.pending[c.key]++
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.pending[c.key]--; h.pending[c.key] == 0 {
			delete(h.pending, c.key)
		}
	}, true
}

// admit turns an authenticated connection into a lane and returns "", or says
// why not. Then conn still belongs to the caller. It may wait for probeTimeout.
func (h *hub) admit(c *credential, init *clientInit, conn net.Conn) (refusal string) {
	older, refusal := h.tryAdmit(c, init, conn)
	if older != nil && !h.answers(older) {
		h.log.Info("an older session of this client does not answer", "client", c.key, "name", c.name)
		older.wire.Fail("replaced-by-new-session")
		_, refusal = h.tryAdmit(c, init, conn)
	}
	return refusal
}

// tryAdmit also returns the session that stands in the way if it belongs to the
// same credential and may be a leftover from before a network change.
func (h *hub) tryAdmit(c *credential, init *clientInit, conn net.Conn) (older *session, refusal string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, refusedSessionActive // the server restarts: try again soon
	}
	// The registry may have changed since authorize.
	if refusal := h.standing(c); refusal != "" {
		return nil, refusal
	}
	domains, refusal := h.grant(c, init.domains)
	if refusal != "" {
		return nil, refusal
	}

	s := h.live(h.sessions[c.key])
	if s != nil && s.clientNonce != init.nonce {
		return s, refusedSessionActive
	}
	if s != nil && (!slices.Equal(s.requested, init.domains) || s.credit != init.credit) {
		return nil, refusedSessionActive
	}
	for _, d := range domains {
		holder := h.live(h.routes[d])
		// The owner of a domain takes it from a legacy client, see handover.
		if holder != nil && holder != s && (holder.cred.dual() || !c.dual()) {
			return nil, refusedDomainActive
		}
	}

	isNew := s == nil
	if isNew {
		limits := h.limits
		limits.Credit = init.credit
		s = &session{
			cred: c, clientNonce: init.nonce, serverNonce: wire.NewNonce(), requested: init.domains, credit: init.credit,
			since: time.Now(), wire: wire.NewSession(wire.RoleServer, limits, h.log.With("client", c.key, "name", c.name)),
			domains: domains, maxStreams: limits.MaxStreams, recycleAfter: h.recycleAfter,
		}
	}
	ack, err := json.Marshal(wire.ServerInit{
		Version: wire.Version, Capability: wire.Capability, ClientSession: init.nonce, ServerSession: s.serverNonce,
		MaxFrameSize: wire.MaxPayload, MaxConcurrentStreams: s.maxStreams, Domains: s.domains, Credit: s.credit,
	})
	if err != nil {
		return nil, refusedUnknown
	}
	lane := wire.NewLane(init.lane, conn)
	lane.Preface = wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: ack})
	switch err := s.wire.AddLane(lane); {
	case errors.Is(err, wire.ErrLaneLimit):
		return nil, refusedLimit
	case err != nil: // the name is in use, or the session just ended
		return nil, refusedSessionActive
	}
	s.lanes = append(s.lanes, lane)
	if isNew {
		h.sessions[c.key] = s
		h.wg.Go(func() { h.watch(s) })
		for _, d := range domains {
			h.claim(d, s)
		}
		h.enforce() // an owner that connects ends all claims of legacy clients to its domains
		aliases, withheld := h.aliases(s)
		h.log.Info("client connected", "client", c.key, "name", c.name, "domains", domains, "aliases", aliases, "remote", conn.RemoteAddr().String())
		if len(withheld) > 0 {
			h.log.Warn("alias not served: the client asked for only some of its domains", "client", c.key, "name", c.name, "aliases", withheld, "domains", domains)
		}
	}
	h.changed()
	return nil, ""
}

// live returns s, or nil if it has ended. It needs the mutex, like everything
// below. A session that ended may still be in the maps for a moment.
func (h *hub) live(s *session) *session {
	if s != nil && s.wire.Err() != nil {
		h.remove(s)
		return nil
	}
	return s
}

func (h *hub) remove(s *session) {
	if h.sessions[s.cred.key] == s {
		delete(h.sessions, s.cred.key)
	}
	maps.DeleteFunc(h.routes, func(_ string, o *session) bool { return o == s })
	h.changed()
}

func (h *hub) evict(s *session, reason string) {
	h.log.Warn("client disconnected by the server", "client", s.cred.key, "name", s.cred.name, "reason", reason)
	s.wire.Fail(reason) // ends every request and WebSocket
	h.remove(s)
}

// listed reports whether the registry has exactly this client, valid or not.
func (h *hub) listed(p *dualauth.Peer) bool {
	e, ok := h.registry.Lookup(p.Serial)
	return ok && e.Role == pki.RoleClient && e.PQKeyHash == p.PQKeyHash && e.ClassicKeyHash == p.ClassicKeyHash &&
		slices.Equal(e.Domains, p.Domains)
}

// standing returns "" for a credential that is valid now, else the refusal.
func (h *hub) standing(c *credential) string {
	expired := time.Now().After(c.notAfter)
	revoked := false
	if c.dual() {
		if !h.listed(c.peer) {
			return refusedUnknown
		}
		e, _ := h.registry.Lookup(c.peer.Serial)
		revoked, expired = e.Revoked, expired || !e.Revoked && !e.Active(time.Now())
	} else {
		if h.legacy == nil {
			return refusedUnknown
		}
		revoked = h.legacy.revoked[strings.TrimPrefix(c.key, "legacy:")]
	}
	switch {
	case revoked:
		return refusedRevoked
	case expired:
		return refusedExpired
	}
	return ""
}

// grant returns which of the requested domains c may serve now. For a legacy
// client it leaves out those that have an owner in the registry. If the domain
// was named for handover, they are left out only while the owner is connected.
// An alias is never handed over: only the session of its client serves it.
func (h *hub) grant(c *credential, requested []string) (domains []string, refusal string) {
	if len(requested) == 0 {
		requested = c.domains
	}
	refusal = refusedUnknown // if nothing is left
	for _, d := range requested {
		if !slices.Contains(c.domains, d) {
			return nil, refusedUnknown
		}
		owner, owned := h.registry.Owner(d)
		if c.dual() && (!owned || owner.Serial != c.peer.Serial) {
			return nil, refusedUnknown
		}
		if !c.dual() && owned && (h.handover[d] == nil || slices.Contains(owner.Aliases, d) || h.live(h.sessions[dualKey(owner.Serial)]) != nil) {
			refusal = refusedDomainActive
			continue
		}
		domains = append(domains, d)
	}
	if len(domains) == 0 {
		return nil, refusal
	}
	return domains, ""
}

// claim routes d to s.
func (h *hub) claim(d string, s *session) {
	if old := h.routes[d]; old != nil && old != s {
		h.evict(old, "replaced")
	}
	h.routes[d] = s
	t := h.handover[d]
	if t == nil {
		return
	}
	if t.last != nil && t.last.dual() != s.cred.dual() {
		t.takeovers++
		t.at = time.Now()
		h.log.Warn("domain taken over", "domain", d, "from", t.last.key, "to", s.cred.key)
	}
	t.last = s.cred
}

// enforce applies the registry, the revocation list and the clock to every
// session.
func (h *hub) enforce() {
	for _, s := range h.sessions {
		reason := h.standing(s.cred)
		if reason == "" {
			domains, _ := h.grant(s.cred, s.requested)
			if slices.ContainsFunc(s.domains, func(d string) bool { return !slices.Contains(domains, d) }) {
				reason = "replaced"
			}
		}
		if reason != "" {
			h.evict(s, reason)
		}
	}
	// A legacy client that also serves other domains stays connected while the
	// owner of one of them comes and goes, so it has to get that one back here.
	for _, s := range h.sessions {
		if s.cred.dual() {
			continue
		}
		domains, _ := h.grant(s.cred, s.requested)
		for _, d := range domains {
			if h.live(h.routes[d]) == nil {
				s.domains = append(s.domains, d)
				h.claim(d, s)
			}
		}
	}
}

// serving returns the live session that answers for domain. An alias has no
// route of its own: it goes to the session of the client that the registry
// gives it to. So a registry that adds, moves or removes an alias takes effect
// at once, and no client can claim one.
func (h *hub) serving(domain string) *session {
	if s := h.live(h.routes[domain]); s != nil {
		return s
	}
	if e, ok := h.registry.Owner(domain); ok && slices.Contains(e.Aliases, domain) {
		if s := h.live(h.sessions[dualKey(e.Serial)]); s != nil && servesAll(s, e) {
			return s
		}
	}
	return nil
}

// servesAll reports whether s serves every domain of its identity. Only then
// is it clear where an alias belongs: a client that asked for some of its
// domains has a target for those, which may be the wrong one for the alias.
// The domains of a session are distinct and all in the identity.
func servesAll(s *session, e pki.Entry) bool { return len(s.domains) == len(e.Domains) }

// aliases returns the names that s serves beyond those it asked for, and the
// ones it would serve if it had asked for all its domains.
func (h *hub) aliases(s *session) (served, withheld []string) {
	if !s.cred.dual() {
		return nil, nil
	}
	e, ok := h.registry.Lookup(s.cred.peer.Serial)
	if !ok || !e.Active(time.Now()) {
		return nil, nil
	}
	if !servesAll(s, e) {
		return nil, e.Aliases
	}
	return e.Aliases, nil
}

func (h *hub) known(domain string) bool {
	if _, ok := h.registry.Owner(domain); ok {
		return true
	}
	return h.legacy != nil && h.legacy.valid(domain)
}

// The methods below take the mutex themselves.

// refresh reads the registry and the legacy files again. If one cannot be read,
// the last good version stays in force: a bad upload must neither lock out the
// owner nor bring back a revoked client.
func (h *hub) refresh(registryPath, legacyDir string) {
	h.mu.Lock()
	registry, legacy := h.registry, h.legacy // only refresh changes them
	h.mu.Unlock()

	next, registryErr := registry.Reload(registryPath)
	if registryErr == nil {
		registry = next
	}
	var legacyErr error
	if legacy != nil {
		var next *legacyTrust
		if next, legacyErr = loadLegacyTrust(legacyDir); legacyErr == nil {
			maps.Copy(next.revoked, legacy.revoked) // a truncated upload must not undo a revocation
			legacy = next
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if registry != h.registry {
		h.log.Info("registry loaded", "generation", registry.Generation)
	}
	h.logHealth("registry", h.registryErr, registryErr)
	h.logHealth("legacy files", h.legacyErr, legacyErr)
	h.registry, h.registryErr = registry, registryErr
	h.legacy, h.legacyErr = legacy, legacyErr
	h.enforce()
	h.changed()
}

func (h *hub) logHealth(what string, before, now error) {
	switch {
	case now != nil && (before == nil || before.Error() != now.Error()):
		h.log.Error(what+" cannot be read, still using the last good version", "err", now)
	case now == nil && before != nil:
		h.log.Info(what + " can be read again")
	}
}

// route finds the session for a domain, or the answer for the browser.
func (h *hub) route(domain string) (s *session, status int, text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.serving(domain); s != nil {
		return s, 0, ""
	}
	if h.known(domain) {
		return nil, 502, notConnected(domain)
	}
	if h.registryErr != nil || h.legacyErr != nil {
		// The version that could not be read may list the domain.
		return nil, 503, "Domain metadata unavailable"
	}
	return nil, 404, "Unknown tunnel domain"
}

func notConnected(domain string) string {
	return fmt.Sprintf("Tunnel client not connected for %s", domain)
}

// allowed reports whether a public certificate may be requested for domain.
func (h *hub) allowed(domain string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.known(domain) || h.serving(domain) != nil
}

// domains lists every domain for which allowed is true.
func (h *hub) domains() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	names := h.registry.Domains()
	if h.legacy != nil {
		for d := range h.legacy.issued {
			if h.legacy.valid(d) {
				names = append(names, d)
			}
		}
	}
	for d := range h.routes {
		names = append(names, d)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// watch keeps a session alive, and forgets it when it has ended.
func (h *hub) watch(s *session) {
	tick := time.NewTicker(h.pingInterval)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			for _, l := range s.wire.Lanes() {
				if time.Since(l.LastPong) > h.pongTimeout {
					h.log.Warn("client does not answer", "client", s.cred.key, "name", s.cred.name, "lane", l.Name)
					s.wire.Fail("keepalive-timeout")
				}
			}
			h.ping(s)
		case <-s.wire.Failed():
			h.mu.Lock()
			defer h.mu.Unlock()
			h.remove(s)
			h.log.Info("client disconnected", "client", s.cred.key, "name", s.cred.name, "err", s.wire.Err())
			return
		}
	}
}

func (h *hub) ping(s *session) {
	h.mu.Lock()
	lanes := slices.Clone(s.lanes)
	h.mu.Unlock()
	for _, l := range lanes {
		l.Ping()
	}
}

// answers sends a PING on every lane and reports whether any answer arrives.
func (h *hub) answers(s *session) bool {
	before := map[string]time.Time{}
	for _, l := range s.wire.Lanes() {
		before[l.Name] = l.LastPong
	}
	h.ping(s)
	deadline := time.After(probeTimeout)
	tick := time.NewTicker(probeTimeout / 100)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if slices.ContainsFunc(s.wire.Lanes(), func(l wire.LaneInfo) bool { return l.LastPong.After(before[l.Name]) }) {
				return true
			}
		case <-s.wire.Failed():
			return false
		case <-deadline:
			return false
		}
	}
}

// close ends every session and admits no new one.
func (h *hub) close() {
	h.mu.Lock()
	h.closed = true
	for _, s := range h.sessions {
		s.wire.Fail("server-stopping")
	}
	h.mu.Unlock()
	h.wg.Wait()
}

// changed asks for a new status file.
func (h *hub) changed() {
	select {
	case h.dirty <- struct{}{}:
	default:
	}
}

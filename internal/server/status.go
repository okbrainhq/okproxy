package server

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

// staleAfter is when a status file is too old to belong to a running server,
// which writes it every pollInterval.
const staleAfter = 15 * time.Second

// Status is the content of the status file.
type Status struct {
	Version         int              `json:"v"` // 1
	PID             int              `json:"pid"`
	Mode            string           `json:"mode"` // behind-proxy | edge
	Started         time.Time        `json:"started"`
	Updated         time.Time        `json:"updated"`
	IdentityExpires time.Time        `json:"identityExpires"`
	Registry        RegistryStatus   `json:"registry"`
	Legacy          *Health          `json:"legacy,omitempty"` // only with a legacy directory
	Sessions        []SessionStatus  `json:"sessions"`
	Handover        []HandoverStatus `json:"handover,omitempty"`
}

// Health says whether the files on disk could be read the last time. If not,
// the last good version is in force.
type Health struct {
	Healthy bool   `json:"healthy"`
	Error   string `json:"error,omitempty"`
}

type RegistryStatus struct {
	Generation uint64 `json:"generation"`
	Health
}

type SessionStatus struct {
	Key           string       `json:"key"` // dual:<hex serial> | legacy:<decimal serial>
	Name          string       `json:"name"`
	Domains       []string     `json:"domains"`
	Aliases       []string     `json:"aliases,omitempty"` // names that the registry adds and that are served now
	Since         time.Time    `json:"since"`
	ActiveStreams int          `json:"activeStreams"`
	Lanes         []LaneStatus `json:"lanes"`
}

type LaneStatus struct {
	Name  string    `json:"name"`
	Since time.Time `json:"since"`
	RTTMs float64   `json:"rttMs"` // 0 before the first PONG
}

type HandoverStatus struct {
	Domain    string    `json:"domain"`
	Holder    string    `json:"holder,omitempty"` // key of the session that serves it now
	Takeovers int       `json:"takeovers"`
	Last      time.Time `json:"last,omitzero"`
}

// fill adds what the hub knows.
func (h *hub) fill(s *Status) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s.Registry = RegistryStatus{h.registry.Generation, health(h.registryErr)}
	if h.legacy != nil {
		s.Legacy = new(health(h.legacyErr))
	}
	s.Sessions = []SessionStatus{}
	for _, o := range h.sessions {
		aliases, _ := h.aliases(o)
		e := SessionStatus{Key: o.cred.key, Name: o.cred.name, Domains: slices.Clone(o.domains), Aliases: aliases, Since: o.since, ActiveStreams: o.activeStreams()}
		for _, l := range o.wire.Lanes() {
			e.Lanes = append(e.Lanes, LaneStatus{l.Name, l.Since, float64(l.RTT.Microseconds()) / 1000})
		}
		if len(e.Lanes) > 0 { // otherwise it has just ended
			s.Sessions = append(s.Sessions, e)
		}
	}
	slices.SortFunc(s.Sessions, func(a, b SessionStatus) int { return cmp.Compare(a.Key, b.Key) })
	for d, t := range h.handover {
		e := HandoverStatus{Domain: d, Takeovers: t.takeovers, Last: t.at}
		if holder := h.serving(d); holder != nil {
			e.Holder = holder.cred.key
		}
		s.Handover = append(s.Handover, e)
	}
	slices.SortFunc(s.Handover, func(a, b HandoverStatus) int { return cmp.Compare(a.Domain, b.Domain) })
}

func health(err error) Health {
	if err != nil {
		return Health{Error: err.Error()}
	}
	return Health{Healthy: true}
}

func writeStatus(path string, s *Status) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return pki.WriteSecret(path, append(data, '\n'))
}

// ReadStatus reads a status file.
func ReadStatus(path string) (*Status, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseStatus(data)
}

// ParseStatus decodes the content of a status file.
func ParseStatus(data []byte) (*Status, error) {
	var s Status
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("not a status file: %w", err)
	}
	if s.Version != 1 || s.Updated.IsZero() {
		return nil, errors.New("not a status file of version 1")
	}
	return &s, nil
}

// Problems lists what keeps the server from being ready. Each expected session
// is given by key or name.
func (s *Status) Problems(expected []string, now time.Time) []string {
	var problems []string
	if age := now.Sub(s.Updated); age > staleAfter {
		problems = append(problems, fmt.Sprintf("the status is %s old: the server is not running or hangs", age.Round(time.Second)))
	}
	if !s.Registry.Healthy {
		problems = append(problems, "registry: "+s.Registry.Error)
	}
	if s.Legacy != nil && !s.Legacy.Healthy {
		problems = append(problems, "legacy files: "+s.Legacy.Error)
	}
	for _, want := range expected {
		if !slices.ContainsFunc(s.Sessions, func(e SessionStatus) bool { return e.Key == want || e.Name == want }) {
			problems = append(problems, want+" is not connected")
		}
	}
	return problems
}

// RegistryProblems checks freshness and registry health/generation independently
// of legacy-file or session faults.
func (s *Status) RegistryProblems(minGeneration uint64, now time.Time) []string {
	var problems []string
	if age := now.Sub(s.Updated); age > staleAfter {
		problems = append(problems, fmt.Sprintf("the status is %s old: the server is not running or hangs", age.Round(time.Second)))
	}
	if !s.Registry.Healthy {
		problems = append(problems, "registry: "+s.Registry.Error)
	}
	if minGeneration > 0 && s.Registry.Generation < minGeneration {
		problems = append(problems, fmt.Sprintf("registry generation is %d, want at least %d", s.Registry.Generation, minGeneration))
	}
	return problems
}

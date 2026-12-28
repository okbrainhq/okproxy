package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
)

// MockScenarios are the values of --mock.
var MockScenarios = []string{"connected", "connecting", "reconnecting", "failed"}

// NewMockRunner returns a runner that talks to nobody. It exists to develop
// and test the page without a tunnel server.
func NewMockRunner(scenario string) func(client.Config, *slog.Logger) (Runner, error) {
	return func(c client.Config, log *slog.Logger) (Runner, error) {
		m := &mockRunner{scenario: scenario, log: log, changed: make(chan struct{}, 1)}
		server := c.Server
		if server == "" {
			server = c.Identity.Server
		}
		domains := c.Domains
		if len(domains) == 0 {
			domains = c.Identity.Domains
		}
		m.status = client.Status{
			Version: client.StatusVersion, State: client.StateConnecting, Since: time.Now(), Server: server, Target: c.Target,
			Name: c.Identity.Name, Domains: domains, CertExpires: c.Identity.NotAfter, Lanes: []client.Lane{},
		}
		names := []string{"default"}
		if c.Multipath {
			names = []string{"en0", "en7"}
		}
		for _, name := range names {
			for i := range c.ParallelSockets {
				if c.ParallelSockets > 1 {
					m.lanes = append(m.lanes, fmt.Sprintf("%s#%d", name, i+1))
				} else {
					m.lanes = append(m.lanes, name)
				}
			}
		}
		return m, nil
	}
}

type mockRunner struct {
	scenario string
	lanes    []string
	log      *slog.Logger
	changed  chan struct{}

	mu     sync.Mutex
	status client.Status
}

func (m *mockRunner) Changed() <-chan struct{} { return m.changed }

func (m *mockRunner) Status() client.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.status
	s.Lanes = append([]client.Lane{}, s.Lanes...)
	return s
}

func (m *mockRunner) set(f func(*client.Status)) {
	m.mu.Lock()
	f(&m.status)
	m.mu.Unlock()
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

func (m *mockRunner) Run(ctx context.Context) error {
	st := m.Status()
	m.log.Info("connecting", "server", st.Server, "lanes", len(m.lanes))
	m.set(func(s *client.Status) {
		for _, name := range m.lanes {
			s.Lanes = append(s.Lanes, client.Lane{Name: name, State: client.LaneConnecting, Since: time.Now()})
		}
	})
	tick := time.NewTicker(700 * time.Millisecond)
	defer tick.Stop()
	for step := 1; ; step++ {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		switch {
		case m.scenario == "failed":
			return errors.New("the server refused this identity: revoked")
		case m.scenario == "connecting":
		case m.scenario == "reconnecting":
			m.log.Warn("connection lost, trying again", "attempt", step, "error", "dial tcp: connection refused")
			m.set(func(s *client.Status) {
				if s.State != client.StateReconnecting {
					s.State, s.Since = client.StateReconnecting, time.Now()
				}
				s.Reconnects, s.Error = step, "dial tcp: connection refused"
			})
		case step == 1:
			m.log.Info("connected", "server", st.Server)
			m.set(func(s *client.Status) {
				s.State, s.Since = client.StateConnected, time.Now()
				for i := range s.Lanes {
					s.Lanes[i].State, s.Lanes[i].Since, s.Lanes[i].RTTMs = client.LaneConnected, time.Now(), 18+rand.Float64()*9
				}
			})
		default:
			m.set(func(s *client.Status) {
				s.ActiveStreams = rand.IntN(5)
				s.BytesIn += rand.Uint64N(40_000)
				s.BytesOut += rand.Uint64N(900_000)
			})
			if step%4 == 0 {
				m.log.Info("request", "method", "GET", "path", "/api/items?page=1", "status", 200, "ms", 12+rand.IntN(80))
			}
		}
	}
}

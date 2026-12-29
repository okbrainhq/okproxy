package app

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
)

// Settings is what the user can change. It is stored as settings.json.
type Settings struct {
	Server            string   `json:"server"` // empty: use the address in the identity
	Target            string   `json:"target"`
	Domains           []string `json:"domains"` // empty: all domains of the identity
	PreserveHost      bool     `json:"preserveHost"`
	Multipath         bool     `json:"multipath"`
	ParallelSockets   int      `json:"parallelSockets"`
	TargetTimeoutMs   int64    `json:"targetTimeoutMs"`   // negative: off
	TargetKeepaliveMs int64    `json:"targetKeepaliveMs"` // negative: off
	Autostart         bool     `json:"autostart"`
}

func defaultSettings() Settings {
	d := client.DefaultConfig()
	return Settings{
		Domains: []string{}, ParallelSockets: d.ParallelSockets,
		TargetTimeoutMs: d.TargetTimeout.Milliseconds(), TargetKeepaliveMs: d.TargetKeepAlive.Milliseconds(),
	}
}

const (
	maxDomains   = 32
	maxTimeoutMs = 7 * 24 * 3600 * 1000
)

// normalize trims and checks s. It does not know the identity.
func (s *Settings) normalize(normalizeDomain func(string) (string, error)) error {
	s.Server, s.Target = strings.TrimSpace(s.Server), strings.TrimSpace(s.Target)
	if s.Server != "" {
		if err := checkHostPort(s.Server); err != nil {
			return &userError{"Server: " + err.Error(), "server"}
		}
	}
	if s.Target != "" {
		if err := checkHostPort(s.Target); err != nil {
			return &userError{"Local target: " + err.Error(), "target"}
		}
	}
	domains := []string{}
	for _, d := range s.Domains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		d, err := normalizeDomain(d)
		if err != nil {
			return &userError{"Domains: " + err.Error(), "domains"}
		}
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	if len(domains) > maxDomains {
		return &userError{fmt.Sprintf("Domains: at most %d", maxDomains), "domains"}
	}
	s.Domains = domains
	if s.ParallelSockets < 1 || s.ParallelSockets > 32 {
		return &userError{"Parallel connections: choose 1 to 32", "parallelSockets"}
	}
	for _, t := range []struct {
		field, label string
		value        *int64
	}{
		{"targetTimeoutMs", "Response timeout", &s.TargetTimeoutMs},
		{"targetKeepaliveMs", "Idle connections", &s.TargetKeepaliveMs},
	} {
		if *t.value == 0 || *t.value > maxTimeoutMs {
			return &userError{t.label + ": choose a time up to 7 days, or no limit", t.field}
		}
		*t.value = max(*t.value, -1)
	}
	return nil
}

// checkHostPort accepts host:port and [IPv6]:port.
func checkHostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || strings.ContainsAny(host, "/@?# \t\\") {
		return errors.New("write it as host:port, for example localhost:3000 or [::1]:3000")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return errors.New("the port must be a number from 1 to 65535")
	}
	return nil
}

// sameTunnel reports whether changing s to o leaves the running tunnel as it is.
func (s Settings) sameTunnel(o Settings) bool {
	o.Autostart = s.Autostart
	return s.equal(o)
}

func (s Settings) equal(o Settings) bool {
	return s.Server == o.Server && s.Target == o.Target && slices.Equal(s.Domains, o.Domains) &&
		s.PreserveHost == o.PreserveHost && s.Multipath == o.Multipath && s.ParallelSockets == o.ParallelSockets &&
		s.TargetTimeoutMs == o.TargetTimeoutMs && s.TargetKeepaliveMs == o.TargetKeepaliveMs && s.Autostart == o.Autostart
}

func (s Settings) apply(c *client.Config) {
	c.Server, c.Target, c.Domains = s.Server, s.Target, slices.Clone(s.Domains)
	c.PreserveHost, c.Multipath, c.ParallelSockets = s.PreserveHost, s.Multipath, s.ParallelSockets
	c.TargetTimeout = time.Duration(s.TargetTimeoutMs) * time.Millisecond
	c.TargetKeepAlive = time.Duration(s.TargetKeepaliveMs) * time.Millisecond
}

type storedSettings struct {
	Settings
	ActiveIdentity string            `json:"activeIdentity,omitempty"`
	Identities     *[]storedIdentity `json:"identities,omitempty"`
}

// loadStoredSettings reads settings.json including any registered client keys.
// A damaged file must not stop the app from opening: it is moved aside, the
// defaults apply and the warning says so. Unknown fields are ignored, so that
// going back to an older version works.
func loadStoredSettings(path string, normalizeDomain func(string) (string, error)) (s Settings, activeID string, identities []storedIdentity, hasIdentities, exists bool, warning string) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return defaultSettings(), "", nil, false, false, ""
	}
	raw := storedSettings{Settings: defaultSettings()}
	if err == nil {
		err = json.Unmarshal(data, &raw)
	}
	if err == nil {
		err = raw.Settings.normalize(normalizeDomain)
	}
	if err != nil {
		kept := path + ".damaged"
		if os.Rename(path, kept) != nil {
			kept = path
		}
		return defaultSettings(), "", nil, false, true, fmt.Sprintf("The saved settings could not be read, so the defaults are used. The old file is %s.", kept)
	}

	s = raw.Settings
	if raw.Identities == nil {
		return s, "", nil, false, true, ""
	}

	hasIdentities = true
	seenID := map[string]bool{}
	seenPath := map[string]bool{}
	identities = make([]storedIdentity, 0, len(*raw.Identities))
	for _, item := range *raw.Identities {
		item.ID = strings.TrimSpace(item.ID)
		item.Path = strings.TrimSpace(item.Path)
		if item.ID == "" || item.Path == "" || seenID[item.ID] || seenPath[item.Path] {
			continue
		}
		seenID[item.ID] = true
		seenPath[item.Path] = true
		normalizeStoredIdentity(&item, normalizeDomain)
		identities = append(identities, item)
	}
	for _, item := range identities {
		if item.ID == raw.ActiveIdentity {
			activeID = item.ID
			s.Server = item.Server
			s.Target = item.Target
			s.Domains = slices.Clone(item.Domains)
			if s.Domains == nil {
				s.Domains = []string{}
			}
			break
		}
	}
	return s, activeID, identities, hasIdentities, true, ""
}

func normalizeStoredIdentity(item *storedIdentity, normalizeDomain func(string) (string, error)) {
	item.Server = strings.TrimSpace(item.Server)
	if item.Server != "" && checkHostPort(item.Server) != nil {
		item.Server = ""
	}
	item.Target = strings.TrimSpace(item.Target)
	if item.Target != "" && checkHostPort(item.Target) != nil {
		item.Target = ""
	}
	domains := []string{}
	for _, d := range item.Domains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		if norm, err := normalizeDomain(d); err == nil && !slices.Contains(domains, norm) {
			domains = append(domains, norm)
		}
	}
	if len(domains) > maxDomains {
		domains = domains[:maxDomains]
	}
	item.Domains = domains
}

func saveStoredSettings(path string, s Settings, activeID string, identities []storedIdentity) error {
	list := cloneStoredIdentities(identities)
	raw := storedSettings{
		Settings:       s,
		ActiveIdentity: activeID,
		Identities:     &list,
	}
	data, err := json.Marshal(raw, jsontext.WithIndent("  "))
	if err != nil {
		return err
	}
	return writeFile(path, append(data, '\n'))
}

package app

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
)

// Settings is what the user can change. Per-key fields (Server, Target,
// Domains) are stored strictly inside each registered key in settings.json and
// projected here for the active key only.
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
			return &userError{message: "Server: " + err.Error(), field: "server"}
		}
	}
	if s.Target != "" {
		if err := checkHostPort(s.Target); err != nil {
			return &userError{message: "Local target: " + err.Error(), field: "target"}
		}
	}
	domains := []string{}
	for _, d := range s.Domains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		d, err := normalizeDomain(d)
		if err != nil {
			return &userError{message: "Domains: " + err.Error(), field: "domains"}
		}
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	if len(domains) > maxDomains {
		return &userError{message: fmt.Sprintf("Domains: at most %d", maxDomains), field: "domains"}
	}
	s.Domains = domains
	if s.ParallelSockets < 1 || s.ParallelSockets > 32 {
		return &userError{message: "Parallel connections: choose 1 to 32", field: "parallelSockets"}
	}
	for _, t := range []struct {
		field, label string
		value        *int64
	}{
		{"targetTimeoutMs", "Response timeout", &s.TargetTimeoutMs},
		{"targetKeepaliveMs", "Idle connections", &s.TargetKeepaliveMs},
	} {
		if *t.value == 0 || *t.value > maxTimeoutMs {
			return &userError{message: t.label + ": choose a time up to 7 days, or no limit", field: t.field}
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

// settingsForIdentity returns a copy of the global options combined strictly
// with item's own per-key Server, Target, and Domains.
func (s Settings) forIdentity(item storedIdentity) Settings {
	out := s
	out.Server = item.Server
	out.Target = item.Target
	out.Domains = slices.Clone(item.Domains)
	if out.Domains == nil {
		out.Domains = []string{}
	}
	return out
}

// storedSettingsFile is the on-disk shape of settings.json.
// Server, Target and Domains live ONLY inside each registered key entry and are
// never stored or read at the top level.
type storedSettingsFile struct {
	PreserveHost      bool              `json:"preserveHost"`
	Multipath         bool              `json:"multipath"`
	ParallelSockets   int               `json:"parallelSockets"`
	TargetTimeoutMs   int64             `json:"targetTimeoutMs"`
	TargetKeepaliveMs int64             `json:"targetKeepaliveMs"`
	Autostart         bool              `json:"autostart"`
	ActiveIdentity    string            `json:"activeIdentity,omitempty"`
	Identities        *[]storedIdentity `json:"identities,omitempty"`
}

func (f storedSettingsFile) toGlobalSettings() Settings {
	return Settings{
		Domains:           []string{},
		PreserveHost:      f.PreserveHost,
		Multipath:         f.Multipath,
		ParallelSockets:   f.ParallelSockets,
		TargetTimeoutMs:   f.TargetTimeoutMs,
		TargetKeepaliveMs: f.TargetKeepaliveMs,
		Autostart:         f.Autostart,
	}
}

// loadStoredSettings reads settings.json including any registered client keys.
// Top-level server/target/domains from older shapes are never carried over:
// routing settings come strictly from the active registration. A damaged file
// must not stop the app from opening: it is moved aside, the defaults apply and
// the warning says so.
func loadStoredSettings(stateDir, path string, normalizeDomain func(string) (string, error)) (s Settings, activeID string, identities []storedIdentity, exists bool, warning string) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return defaultSettings(), "", []storedIdentity{}, false, ""
	}
	def := defaultSettings()
	raw := storedSettingsFile{
		PreserveHost:      def.PreserveHost,
		Multipath:         def.Multipath,
		ParallelSockets:   def.ParallelSockets,
		TargetTimeoutMs:   def.TargetTimeoutMs,
		TargetKeepaliveMs: def.TargetKeepaliveMs,
		Autostart:         def.Autostart,
	}
	if err == nil {
		err = json.Unmarshal(data, &raw)
	}
	if err == nil {
		s = raw.toGlobalSettings()
		err = s.normalize(normalizeDomain)
	}
	if err != nil {
		kept := path + ".damaged"
		if os.Rename(path, kept) != nil {
			kept = path
		}
		return defaultSettings(), "", []storedIdentity{}, true, fmt.Sprintf("The saved settings could not be read, so the defaults are used. The old file is %s.", kept)
	}

	if raw.Identities == nil {
		return s, "", []storedIdentity{}, true, ""
	}

	seenID := map[string]bool{}
	seenResolved := map[string]bool{}
	identities = make([]storedIdentity, 0, len(*raw.Identities))
	for _, item := range *raw.Identities {
		item.ID = strings.TrimSpace(item.ID)
		item.Path = strings.TrimSpace(item.Path)
		item.File = strings.TrimSpace(item.File)
		item.ClientName = strings.TrimSpace(item.ClientName)
		item.CAPQ = strings.TrimSpace(item.CAPQ)
		item.CAClassic = strings.TrimSpace(item.CAClassic)
		item.ContentSHA256 = strings.ToLower(strings.TrimSpace(item.ContentSHA256))
		if !isValidSHA256Hex(item.ContentSHA256) {
			item.ContentSHA256 = ""
		}
		if item.ID == "" || seenID[item.ID] {
			continue
		}
		if item.Managed {
			normalizeManagedLocation(&item)
			if item.File == "" && item.Path == "" {
				continue
			}
		} else {
			item.File = ""
			item.ContentSHA256 = ""
			if item.Path == "" {
				continue
			}
			item.Path = filepath.Clean(item.Path)
		}
		if resolved, rerr := resolveStoredIdentityPath(stateDir, item); rerr == nil {
			if seenResolved[resolved] {
				continue
			}
			seenResolved[resolved] = true
		}
		seenID[item.ID] = true
		normalizeStoredIdentity(&item, normalizeDomain)
		identities = append(identities, item)
	}

	for _, item := range identities {
		if item.ID == raw.ActiveIdentity {
			activeID = item.ID
			s = s.forIdentity(item)
			break
		}
	}
	return s, activeID, identities, true, ""
}

// normalizeManagedLocation keeps managed keys anchored to the owning state
// directory's identities/ folder by relative filename. Known older shapes
// (<any>/identities/<name>.okproxy) are rebased to their filename; ambiguous
// external paths are NOT rebased so they can never be written to or deleted.
func normalizeManagedLocation(item *storedIdentity) {
	if item.File != "" {
		f := strings.TrimPrefix(item.File, "identities/")
		if isValidManagedName(f) {
			item.File = f
			item.Path = ""
			return
		}
		item.File = ""
		return
	}
	if item.Path == "" {
		return
	}
	clean := filepath.Clean(item.Path)
	base := filepath.Base(clean)
	parent := filepath.Base(filepath.Dir(clean))
	if parent == "identities" && isValidManagedName(base) {
		item.File = base
		item.Path = ""
		return
	}
	// Ambiguous external path: leave File empty and retain Path for display only.
	item.File = ""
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
	for i := range list {
		if list[i].Managed && list[i].File != "" {
			list[i].Path = ""
		}
	}
	raw := storedSettingsFile{
		PreserveHost:      s.PreserveHost,
		Multipath:         s.Multipath,
		ParallelSockets:   s.ParallelSockets,
		TargetTimeoutMs:   s.TargetTimeoutMs,
		TargetKeepaliveMs: s.TargetKeepaliveMs,
		Autostart:         s.Autostart,
		ActiveIdentity:    activeID,
		Identities:        &list,
	}
	data, err := json.Marshal(raw, jsontext.WithIndent("  "))
	if err != nil {
		return err
	}
	return writeFile(path, append(data, '\n'))
}

package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

const (
	keyStateOK       = "ok"
	keyStateMissing  = "missing"
	keyStateInsecure = "insecure"
	keyStateInvalid  = "invalid"
	keyStateExpired  = "expired"

	serverStateAccepted  = "accepted"
	serverStateRefused   = "refused"
	serverStateUnchecked = "unchecked"

	legacyIdentityFile      = "identity.okproxy"
	maxRegisteredIdentities = 64

	maxDiscoverPerDir = 256
	maxDiscoverTotal  = 32
)

// currentEuid is overridden only in unit tests to simulate another owner.
var currentEuid = os.Geteuid

// IdentityKey describes one public key inside a client .okproxy file.
type IdentityKey struct {
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"` // SHA-384 hex of SubjectPublicKeyInfo
}

// IdentityEntry is one registered client key file as exposed over HTTP and the menu protocol.
type IdentityEntry struct {
	ID          string        `json:"id"`
	Path        string        `json:"path"`
	Managed     bool          `json:"managed"`
	Active      bool          `json:"active"`
	State       string        `json:"state"`
	Error       string        `json:"error"`
	Name        string        `json:"name"`
	Server      string        `json:"server"`
	Target      string        `json:"target"`
	Domains     []string      `json:"domains"`
	Expires     string        `json:"expires"`
	Serial      string        `json:"serial"`
	Keys        []IdentityKey `json:"keys"`
	ServerState string        `json:"serverState"`
}

// FoundIdentity is an unregistered key file found in the state directory, ~/ or ~/.okproxy-keys/.
type FoundIdentity struct {
	Path    string        `json:"path"`
	State   string        `json:"state"`
	Error   string        `json:"error"`
	Name    string        `json:"name"`
	Server  string        `json:"server"`
	Domains []string      `json:"domains"`
	Expires string        `json:"expires"`
	Serial  string        `json:"serial"`
	Keys    []IdentityKey `json:"keys"`
}

// storedIdentity is the persisted registration and per-key overrides in settings.json.
// By-path registrations persist Path; managed copies persist File (a filename
// inside <stateDir>/identities/, never an absolute path) and ContentSHA256.
type storedIdentity struct {
	ID            string   `json:"id"`
	Path          string   `json:"path,omitempty"`
	File          string   `json:"file,omitempty"`
	Managed       bool     `json:"managed"`
	ContentSHA256 string   `json:"contentSha256,omitempty"`
	ClientName    string   `json:"clientName,omitempty"`
	CAPQ          string   `json:"caPq,omitempty"`
	CAClassic     string   `json:"caClassic,omitempty"`
	Server        string   `json:"server,omitempty"`
	Target        string   `json:"target,omitempty"`
	Domains       []string `json:"domains,omitempty"`
}

func (s storedIdentity) clone() storedIdentity {
	s.Domains = slices.Clone(s.Domains)
	if s.Domains == nil {
		s.Domains = []string{}
	}
	return s
}

func cloneStoredIdentities(in []storedIdentity) []storedIdentity {
	out := make([]storedIdentity, len(in))
	for i, item := range in {
		out[i] = item.clone()
	}
	return out
}

type fileMeta struct {
	dev   uint64
	ino   uint64
	size  int64
	mtime int64
	mode  fs.FileMode
	uid   uint32
}

type cachedIdentity struct {
	meta fileMeta
	id   *pki.Identity
}

type serverVerdict struct {
	serial string
	state  string
}

func newIdentityID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// isValidManagedName reports whether name is a safe managed filename (no path
// separators, no leading dot, ending in .okproxy).
func isValidManagedName(name string) bool {
	if len(name) <= len(".okproxy") || !strings.HasSuffix(name, ".okproxy") {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.ContainsAny(name, "/\\\x00") || name == "." || name == ".." {
		return false
	}
	return filepath.Base(name) == name
}

// managedFilePath returns the display path for a managed copy inside
// <stateDir>/identities/.
func managedFilePath(stateDir, name string) (string, error) {
	if !isValidManagedName(name) {
		return "", errors.New("invalid managed key filename")
	}
	return filepath.Join(filepath.Clean(stateDir), "identities", name), nil
}

// resolveStoredIdentityPath resolves the filesystem path for a stored registration.
// For managed entries it never follows or trusts an external absolute path.
func resolveStoredIdentityPath(stateDir string, item storedIdentity) (string, error) {
	if item.Managed {
		if item.File == "" {
			return "", errors.New("this managed key points outside the state directory and cannot be used; remove it and import or add the key again")
		}
		return managedFilePath(stateDir, item.File)
	}
	p := strings.TrimSpace(item.Path)
	if p == "" || !filepath.IsAbs(p) {
		return "", errors.New("invalid client key path")
	}
	return filepath.Clean(p), nil
}

func displayStoredPath(stateDir string, item storedIdentity) string {
	if resolved, err := resolveStoredIdentityPath(stateDir, item); err == nil {
		return resolved
	}
	if item.Path != "" {
		return item.Path
	}
	return item.File
}

func caFingerprints(id *pki.Identity) (pq, classic string) {
	if id == nil || id.Trust == nil || id.Trust.PQRoot == nil || id.Trust.ClassicRoot == nil {
		return "", ""
	}
	pqSum := sha256.Sum256(id.Trust.PQRoot.Raw)
	classicSum := sha256.Sum256(id.Trust.ClassicRoot.Raw)
	return hex.EncodeToString(pqSum[:]), hex.EncodeToString(classicSum[:])
}

func recordClientIdentity(item *storedIdentity, id *pki.Identity) bool {
	if id == nil || id.Name == "" {
		return false
	}
	pq, classic := caFingerprints(id)
	if pq == "" || classic == "" {
		return false
	}
	item.ClientName = id.Name
	item.CAPQ = pq
	item.CAClassic = classic
	return true
}

func hasClientBinding(item storedIdentity) bool {
	return item.ClientName != "" && item.CAPQ != "" && item.CAClassic != ""
}

// matchesExpectedClient verifies that item has a recorded client name and CA
// binding and that a reloaded key file still belongs to that same logical
// client. A renewed cert or rotated keypair for the same client is allowed;
// missing bindings or a different client/CA are refused.
func matchesExpectedClient(item storedIdentity, displayPath string, id *pki.Identity) (bool, string) {
	if !hasClientBinding(item) {
		return false, fmt.Sprintf(
			"The registration for %s is missing its recorded client name or certificate authority. Remove this entry and add or import the key file again.",
			displayPath,
		)
	}
	if id == nil {
		return false, ""
	}
	if id.Name != item.ClientName {
		return false, fmt.Sprintf(
			"The file at %s now contains client %q instead of %q. Restore %q at this path, or remove this entry and add %q as a new key with its own local target.",
			displayPath, id.Name, item.ClientName, item.ClientName, id.Name,
		)
	}
	pq, classic := caFingerprints(id)
	if pq != item.CAPQ || classic != item.CAClassic {
		return false, fmt.Sprintf(
			"The file at %s now contains %q from a different certificate authority. Restore the original client's key file, or remove this entry and add the new file with its own local target.",
			displayPath, id.Name,
		)
	}
	return true, ""
}

func expandIdentityPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", &userError{message: "Enter the path to a client key file (for example ~/laptop.okproxy).", field: "path"}
	}
	if strings.ContainsRune(p, 0) {
		return "", &userError{message: "The path is not valid.", field: "path"}
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", &userError{message: "Cannot find your home directory to expand ~/.", field: "path"}
		}
		p = filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	if !filepath.IsAbs(p) {
		return "", &userError{message: "Use an absolute path or a path starting with ~/ (for example ~/laptop.okproxy).", field: "path"}
	}
	return filepath.Clean(p), nil
}

// shellQuote formats path for copy-pasteable commands in error messages.
func shellQuote(path string) string {
	if path != "" && !strings.ContainsAny(path, " \t\n\r'\"\\$`!&;|<>()*?[]{}~#") {
		return path
	}
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

func classifyOpenIdentityError(path string, err error) (state, errMsg string) {
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
		return keyStateMissing, fmt.Sprintf("File not found at %s. Check the path, or restore the file.", path)
	case errors.Is(err, syscall.ELOOP):
		return keyStateInsecure, fmt.Sprintf("%s is a symbolic link. Use the real path to the key file instead.", path)
	case errors.Is(err, fs.ErrPermission):
		return keyStateInsecure, fmt.Sprintf("Permission denied reading %s. Make sure you own it and run: chmod 600 %s", path, shellQuote(path))
	case errors.Is(err, syscall.ENXIO):
		return keyStateInvalid, fmt.Sprintf("%s is not a regular file. Choose a .okproxy client key file.", path)
	default:
		return keyStateInvalid, fmt.Sprintf("Cannot open %s: %v. Check the path and file permissions.", path, err)
	}
}

// probeIdentityFile opens path once with O_NOFOLLOW|O_NONBLOCK, checks the
// opened file descriptor for type, owner, mode and size, and parses it as a
// client identity. Error strings never contain file contents.
func probeIdentityFile(path string, parse func([]byte) (*pki.Identity, error), cache *cachedIdentity, forceRead bool, now time.Time) (id *pki.Identity, meta fileMeta, state, errMsg string) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		st, msg := classifyOpenIdentityError(path, err)
		return nil, fileMeta{}, st, msg
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, fileMeta{}, keyStateInvalid, fmt.Sprintf("Cannot inspect %s: %v.", path, err)
	}
	return probeOpenIdentityFile(f, st, path, parse, cache, forceRead, now)
}

// probeManagedIdentityFile opens a managed key copy strictly through an opened
// non-symlinked <stateDir>/identities/ directory handle and validates it with
// the same descriptor checks as probeIdentityFile.
func probeManagedIdentityFile(stateDir, fileName string, parse func([]byte) (*pki.Identity, error), cache *cachedIdentity, forceRead bool, now time.Time) (id *pki.Identity, meta fileMeta, state, errMsg string) {
	displayPath, err := managedFilePath(stateDir, fileName)
	if err != nil {
		return nil, fileMeta{}, keyStateInvalid, err.Error()
	}
	idRoot, err := openManagedDir(stateDir, false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fileMeta{}, keyStateMissing, fmt.Sprintf("File not found at %s. Remove this entry and import or add the key again.", displayPath)
		}
		if errors.Is(err, errManagedDirSymlink) {
			return nil, fileMeta{}, keyStateInsecure, fmt.Sprintf("%s is inside a symbolic link (%s). Managed keys must live in a real identities directory inside the state directory.", displayPath, filepath.Join(filepath.Clean(stateDir), "identities"))
		}
		return nil, fileMeta{}, keyStateInvalid, fmt.Sprintf("Cannot open managed identities directory for %s: %v.", displayPath, err)
	}
	defer idRoot.Close()

	f, st, err := openManagedRegularFile(idRoot, fileName)
	if err != nil {
		keySt, msg := classifyOpenIdentityError(displayPath, err)
		return nil, fileMeta{}, keySt, msg
	}
	defer f.Close()
	return probeOpenIdentityFile(f, st, displayPath, parse, cache, forceRead, now)
}

func probeOpenIdentityFile(f *os.File, st fs.FileInfo, path string, parse func([]byte) (*pki.Identity, error), cache *cachedIdentity, forceRead bool, now time.Time) (id *pki.Identity, meta fileMeta, state, errMsg string) {
	if !st.Mode().IsRegular() {
		return nil, fileMeta{}, keyStateInvalid, fmt.Sprintf("%s is not a regular file. Choose a .okproxy client key file.", path)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	euid := currentEuid()
	if !ok || int(sys.Uid) != euid {
		return nil, fileMeta{}, keyStateInsecure, fmt.Sprintf("%s is not owned by your user. Fix ownership with: chown %d %s", path, euid, shellQuote(path))
	}
	if perm := st.Mode().Perm(); perm&0o077 != 0 {
		return nil, fileMeta{}, keyStateInsecure, fmt.Sprintf("%s is readable by group or others (mode %04o). Restrict it with: chmod 600 %s", path, perm, shellQuote(path))
	}
	if st.Size() > identityMax {
		return nil, fileMeta{}, keyStateInvalid, fmt.Sprintf("%s is too large to be a client key file (limit %d KiB). Choose a valid .okproxy client key file.", path, identityMax>>10)
	}

	meta = fileMeta{
		dev:   uint64(sys.Dev),
		ino:   uint64(sys.Ino),
		size:  st.Size(),
		mtime: st.ModTime().UnixNano(),
		mode:  st.Mode(),
		uid:   sys.Uid,
	}
	if !forceRead && cache != nil && cache.id != nil && cache.meta == meta {
		id = cache.id
	} else {
		data, err := io.ReadAll(io.LimitReader(f, identityMax+1))
		if err != nil {
			return nil, fileMeta{}, keyStateInvalid, fmt.Sprintf("Cannot read %s: %v.", path, err)
		}
		if len(data) > identityMax {
			return nil, fileMeta{}, keyStateInvalid, fmt.Sprintf("%s is too large to be a client key file (limit %d KiB). Choose a valid .okproxy client key file.", path, identityMax>>10)
		}
		id, err = parse(data)
		if err != nil {
			return nil, fileMeta{}, keyStateInvalid, fmt.Sprintf("This file is not a valid OkProxy identity: %s. Choose a .okproxy file made with okproxy ca issue-client.", err.Error())
		}
		if id.Server == "" {
			return nil, fileMeta{}, keyStateInvalid, "This is a server identity file, not a client key file. Choose a client .okproxy file made with okproxy ca issue-client."
		}
	}

	if !id.NotAfter.After(now) {
		return id, meta, keyStateExpired, fmt.Sprintf("This identity expired at %s. Issue a replacement with okproxy ca issue-client --replace and update the file.", id.NotAfter.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	return id, meta, keyStateOK, ""
}

func identityKeys(id *pki.Identity) []IdentityKey {
	if id == nil || id.Pair == nil || id.Pair.PQ.Leaf == nil || id.Pair.Classic.Leaf == nil {
		return []IdentityKey{}
	}
	pq := pki.KeyHash(id.Pair.PQ.Leaf)
	classic := pki.KeyHash(id.Pair.Classic.Leaf)
	return []IdentityKey{
		{Algorithm: "ML-DSA-87", Fingerprint: hex.EncodeToString(pq[:])},
		{Algorithm: "ECDSA P-384", Fingerprint: hex.EncodeToString(classic[:])},
	}
}

func makeIdentityEntry(stored storedIdentity, displayPath string, active bool, id *pki.Identity, state, errMsg string, verdict serverVerdict) IdentityEntry {
	e := IdentityEntry{
		ID:          stored.ID,
		Path:        displayPath,
		Managed:     stored.Managed,
		Active:      active,
		State:       state,
		Error:       errMsg,
		Name:        stored.ClientName,
		Target:      stored.Target,
		Domains:     []string{},
		Keys:        []IdentityKey{},
		ServerState: serverStateUnchecked,
	}
	if id != nil {
		e.Name = id.Name
		e.Server = id.Server
		if len(id.Domains) > 0 {
			e.Domains = slices.Clone(id.Domains)
		}
		if !id.NotAfter.IsZero() {
			e.Expires = id.NotAfter.UTC().Format(time.RFC3339)
		}
		e.Serial = id.Serial
		e.Keys = identityKeys(id)
		if state == keyStateOK && verdict.serial == id.Serial && (verdict.state == serverStateAccepted || verdict.state == serverStateRefused) {
			e.ServerState = verdict.state
		}
	}
	return e
}

func storedMatchesIdentity(item storedIdentity, id *pki.Identity) bool {
	if id == nil || !hasClientBinding(item) {
		return false
	}
	if id.Name != item.ClientName {
		return false
	}
	pq, classic := caFingerprints(id)
	return pq == item.CAPQ && classic == item.CAClassic
}

func isServerRefusedIdentity(errText string) bool {
	if errText == "" {
		return false
	}
	low := strings.ToLower(errText)
	if strings.Contains(low, "revoked") {
		return true
	}
	if strings.Contains(low, "unknown to the server") || strings.Contains(low, "init rejected: unknown") {
		return true
	}
	return strings.Contains(low, "refused this identity") && strings.Contains(low, "unknown")
}

func (a *App) probeFoundIdentity(full string, now time.Time) (FoundIdentity, bool) {
	id, _, state, errMsg := probeIdentityFile(full, a.opts.ParseIdentity, nil, false, now)
	switch state {
	case keyStateOK, keyStateExpired:
		item := FoundIdentity{
			Path:    full,
			State:   state,
			Error:   errMsg,
			Name:    id.Name,
			Server:  id.Server,
			Domains: slices.Clone(id.Domains),
			Serial:  id.Serial,
			Keys:    identityKeys(id),
		}
		if item.Domains == nil {
			item.Domains = []string{}
		}
		if !id.NotAfter.IsZero() {
			item.Expires = id.NotAfter.UTC().Format(time.RFC3339)
		}
		return item, true
	case keyStateInsecure:
		// Include regular *.okproxy files with overly open permissions so the
		// user sees how to fix them, while skipping symlinks/other-owner files
		// that might not belong to this user.
		if strings.Contains(errMsg, "chmod 600") {
			return FoundIdentity{
				Path:    full,
				State:   state,
				Error:   errMsg,
				Domains: []string{},
				Keys:    []IdentityKey{},
			}, true
		}
	}
	return FoundIdentity{}, false
}

// discoverIdentities lists an unregistered older-build identity.okproxy in the
// state directory (if present) and scans ~/ and ~/.okproxy-keys/
// (non-recursively, bounded) for unregistered *.okproxy client key files. It
// never touches Downloads, Desktop or Documents so macOS never raises a TCC prompt.
func (a *App) discoverIdentities() []FoundIdentity {
	a.mu.Lock()
	registered := make(map[string]bool, len(a.identities))
	for _, item := range a.identities {
		if resolved, err := resolveStoredIdentityPath(a.opts.Dir, item); err == nil {
			registered[filepath.Clean(resolved)] = true
		}
	}
	a.mu.Unlock()

	now := time.Now()
	found := []FoundIdentity{}
	seen := map[string]bool{}

	if a.opts.Dir != "" {
		legacyPath := filepath.Clean(filepath.Join(a.opts.Dir, legacyIdentityFile))
		if !registered[legacyPath] {
			if lst, lerr := os.Lstat(legacyPath); lerr == nil && !lst.IsDir() && lst.Mode()&fs.ModeSymlink == 0 {
				seen[legacyPath] = true
				if item, ok := a.probeFoundIdentity(legacyPath, now); ok {
					found = append(found, item)
				}
			}
		}
	}

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return found
	}
	dirs := []string{filepath.Clean(home), filepath.Join(filepath.Clean(home), ".okproxy-keys")}
	for _, dir := range dirs {
		if len(found) >= maxDiscoverTotal {
			break
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		scanned := 0
		for _, de := range entries {
			if scanned >= maxDiscoverPerDir || len(found) >= maxDiscoverTotal {
				break
			}
			scanned++
			name := de.Name()
			if len(name) <= len(".okproxy") || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".okproxy") {
				continue
			}
			if de.IsDir() || de.Type()&fs.ModeSymlink != 0 {
				continue
			}
			full := filepath.Clean(filepath.Join(dir, name))
			if registered[full] || seen[full] {
				continue
			}
			seen[full] = true

			if item, ok := a.probeFoundIdentity(full, now); ok {
				found = append(found, item)
			}
		}
	}
	return found
}

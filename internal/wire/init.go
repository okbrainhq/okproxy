package wire

import (
	"crypto/rand"
	"encoding/hex"
)

const (
	Version    = 2
	Capability = "session-bound-no-wrap-v2"
	MaxLanes   = 64

	// DefaultCredit is the credit window a Go client offers.
	DefaultCredit = 1 << 20
	minCredit     = 64 << 10
	maxCredit     = 2 << 20
)

// ClientInit is the JSON payload of the first frame on a lane: stream 0, type
// INIT, sequence 0. Domains must not be nil, because Node peers require an
// array. Credit is absent for Node clients.
type ClientInit struct {
	Version       int      `json:"version"`
	Capability    string   `json:"capability"`
	ClientSession string   `json:"clientSession"`
	Interface     string   `json:"interface"`
	MaxFrameSize  int      `json:"maxFrameSize"`
	Domains       []string `json:"domains"`
	Credit        int      `json:"credit,omitempty"`
}

// ServerInit is the server's answer. Credit repeats the client's value if the
// server agrees to it, and is absent otherwise.
type ServerInit struct {
	Version              int      `json:"version"`
	Capability           string   `json:"capability"`
	ClientSession        string   `json:"clientSession"`
	ServerSession        string   `json:"serverSession"`
	MaxFrameSize         int      `json:"maxFrameSize"`
	MaxConcurrentStreams int      `json:"maxConcurrentStreams"`
	Domains              []string `json:"domains"`
	Credit               int      `json:"credit,omitempty"`
}

// InitReject replaces ServerInit when a server refuses a lane and says why.
type InitReject struct {
	Error string `json:"error"`
}

// NewNonce returns a session nonce: 32 random bytes in lowercase hex.
func NewNonce() string {
	var b [32]byte
	rand.Read(b[:]) // never fails; it aborts the program instead
	return hex.EncodeToString(b[:])
}

// ValidNonce reports whether s is 64 lowercase hex digits.
func ValidNonce(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidCredit reports whether a credit window from a peer can be agreed to. The
// upper bound keeps a full window plus one frame inside the 4 MiB stream budget.
func ValidCredit(window int) bool { return window >= minCredit && window <= maxCredit }

// creditCost is what a DATA payload of n bytes takes from the window. Both
// peers compute it from the payload length. Charging small frames a minimum
// keeps a full window at 256 frames; without it a burst of tiny frames would
// overflow the 512-frame inbox of a peer that did nothing wrong.
func creditCost(window, n int) uint64 {
	return uint64(max(n, window/256))
}

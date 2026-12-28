// Package client is the tunnel client. This file is its public contract; the
// app, the command line and the menu bar shells depend on nothing else.
package client

import (
	"errors"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

// Config describes one tunnel. Start from DefaultConfig.
type Config struct {
	Identity       *pki.Identity
	LockDir, Owner string // Owner is shown to a second runner, e.g. "OkBrainCC"
	Server         string // optional override of Identity.Server
	Target         string
	Domains        []string // optional subset of the identity's domains

	PreserveHost, Multipath bool
	ParallelSockets         int // 1..32

	// Negative means disabled. Zero is invalid, so that a forgotten field
	// cannot switch a timeout off.
	TargetTimeout, TargetKeepAlive time.Duration
}

// DefaultConfig returns the values used when the user chose nothing.
func DefaultConfig() Config {
	return Config{ParallelSockets: 1, TargetTimeout: 30 * time.Second, TargetKeepAlive: time.Hour}
}

// Lane states.
const (
	LaneConnecting = "connecting"
	LaneConnected  = "connected"
)

// Lane is one connection to the tunnel server.
type Lane struct {
	Name  string    `json:"name"`
	State string    `json:"state"` // connecting | connected
	Since time.Time `json:"since"`
	RTTMs float64   `json:"rttMs"`
}

// StatusVersion is the value of Status.Version.
const StatusVersion = 1

// Tunnel states.
const (
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateReconnecting = "reconnecting"
	StateStopped      = "stopped"
	StateFailed       = "failed"
)

// Status is the one schema for the web UI, --status-fd and the menu bar apps.
type Status struct {
	Version       int       `json:"v"`     // 1
	State         string    `json:"state"` // connecting | connected | reconnecting | stopped | failed
	Error         string    `json:"error,omitempty"`
	Since         time.Time `json:"since"`
	Reconnects    int       `json:"reconnects"`
	Server        string    `json:"server"`
	Target        string    `json:"target"`
	Name          string    `json:"name"`
	Domains       []string  `json:"domains"`
	CertExpires   time.Time `json:"certExpires"`
	Lanes         []Lane    `json:"lanes"`
	ActiveStreams int       `json:"activeStreams"`
	BytesIn       uint64    `json:"bytesIn"`
	BytesOut      uint64    `json:"bytesOut"`
}

var (
	// ErrIdentityInUse means another process runs a tunnel with this identity.
	ErrIdentityInUse = errors.New("this identity is already in use")
	// ErrInvalidConfig means New was given values that can never work.
	ErrInvalidConfig = errors.New("invalid configuration")
)

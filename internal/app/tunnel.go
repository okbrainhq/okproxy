package app

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
	"github.com/okbrainhq/okproxy/internal/pki"
)

// Runner is the part of client.Client that the app uses.
type Runner interface {
	Run(context.Context) error
	Status() client.Status
	Changed() <-chan struct{}
}

const (
	stopLimit  = 10 * time.Second
	statusPoll = 2 * time.Second // counters change without a signal
)

var errStillStopping = errors.New("the previous tunnel did not stop within 10 seconds. Quit OkProxy and open it again")

// tunnel owns at most one runner. start and stop are called by one goroutine
// at a time (App.op); status may be called from anywhere.
type tunnel struct {
	newRunner func(client.Config, *slog.Logger) (Runner, error)
	log       *slog.Logger
	changed   func()
	onStatus  func(identityID, serial string, st client.Status)

	mu     sync.Mutex
	run    *running
	ended  client.Status // the final status of the last run
	wanted bool          // the user wants it up, even if it failed
}

type running struct {
	Runner
	cancel     context.CancelFunc
	done       chan struct{}
	identityID string
	serial     string
	identity   *pki.Identity
}

func (t *tunnel) report(identityID, serial string, st client.Status) {
	if t.onStatus != nil && identityID != "" && serial != "" {
		t.onStatus(identityID, serial, st)
	}
}

// start replaces a running tunnel. A failure is also visible in status.
func (t *tunnel) start(identityID, serial string, id *pki.Identity, cfg client.Config) error {
	if err := t.halt(); err != nil {
		return err
	}
	r, err := t.newRunner(cfg, t.log)
	t.mu.Lock()
	t.wanted = true
	if err != nil {
		ended := client.Status{State: client.StateFailed, Error: err.Error(), Since: time.Now()}
		t.ended = ended
		t.mu.Unlock()
		t.log.Error("tunnel did not start", "error", err)
		t.report(identityID, serial, ended)
		t.changed()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &running{r, cancel, make(chan struct{}), identityID, serial, id}
	t.run = run
	t.mu.Unlock()
	initial := r.Status()
	t.report(identityID, serial, initial)
	go t.watch(run, initial)
	go t.supervise(ctx, run)
	t.changed()
	return nil
}

func (t *tunnel) supervise(ctx context.Context, run *running) {
	err := run.Run(ctx)
	ended := client.Status{State: client.StateStopped, Since: time.Now()}
	if ctx.Err() == nil && err != nil {
		ended.State, ended.Error = client.StateFailed, err.Error()
		ended.Reconnects = run.Status().Reconnects
		t.log.Error("tunnel failed", "error", err)
	}
	run.cancel()
	t.mu.Lock()
	t.run, t.ended = nil, ended
	t.mu.Unlock()
	close(run.done)
	t.report(run.identityID, run.serial, ended)
	t.changed()
}

func (t *tunnel) watch(run *running, last client.Status) {
	tick := time.NewTicker(statusPoll)
	defer tick.Stop()
	reportLive := func(st client.Status) {
		t.mu.Lock()
		current := t.run == run
		t.mu.Unlock()
		if current {
			t.report(run.identityID, run.serial, st)
			t.changed()
		}
	}
	for {
		select {
		case <-run.done:
			return
		case <-run.Changed():
			last = run.Status()
			reportLive(last)
		case <-tick.C:
			if s := run.Status(); !reflect.DeepEqual(s, last) {
				last = s
				reportLive(last)
			}
		}
	}
}

func (t *tunnel) stop() error {
	t.mu.Lock()
	t.wanted = false
	if t.run == nil { // also clears an old failure
		t.ended = client.Status{State: client.StateStopped, Since: time.Now()}
	}
	t.mu.Unlock()
	err := t.halt()
	t.changed()
	return err
}

// halt ends the current runner and waits for it: two runners would fight over
// the lock of the identity.
func (t *tunnel) halt() error {
	t.mu.Lock()
	run := t.run
	t.mu.Unlock()
	if run == nil {
		return nil
	}
	run.cancel()
	select {
	case <-run.done:
		return nil
	case <-time.After(stopLimit):
		return errStillStopping
	}
}

// status returns the live status, or the end of the last run. wanted tells
// whether the user asked for a running tunnel.
func (t *tunnel) status() (s client.Status, live, wanted bool) {
	t.mu.Lock()
	run, s, wanted := t.run, t.ended, t.wanted
	t.mu.Unlock()
	if run != nil {
		return run.Status(), true, wanted
	}
	return s, false, wanted
}

// runningIdentity returns the identity currently served by a live runner, if any.
func (t *tunnel) runningIdentity() (identityID string, id *pki.Identity) {
	t.mu.Lock()
	run := t.run
	t.mu.Unlock()
	if run == nil {
		return "", nil
	}
	return run.identityID, run.identity
}

// fail ends the tunnel for a reason outside of it, such as an expired identity.
func (t *tunnel) fail(reason error) {
	if err := t.halt(); err != nil {
		reason = err
	}
	t.mu.Lock()
	t.wanted = true
	t.ended = client.Status{State: client.StateFailed, Error: reason.Error(), Since: time.Now()}
	t.mu.Unlock()
	t.changed()
}

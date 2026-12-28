package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/okbrainhq/okproxy/internal/server"
)

func init() { commands["status"] = runStatus }

// runStatus lets scripts ask whether a server or client is ready without
// parsing JSON. The lines "generation N", "session KEY ..." and "state S" are
// part of that interface.
func runStatus(args []string) error {
	f := flag.NewFlagSet("okproxy status", flag.ContinueOnError)
	path := f.String("status-file", "", "status `file` of okproxy server or okproxy client")
	wait := f.Duration("wait", 0, "wait up to this long until everything is ready")
	var expected []string
	f.Func("expect", "`key or name` of a client that must be connected (repeatable)", func(s string) error {
		expected = append(expected, s)
		return nil
	})
	switch err := f.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return nil
	case err != nil:
		return usageError{err}
	case *path == "" || f.NArg() > 0:
		return usageError{errors.New("usage: okproxy status --status-file PATH [--wait DURATION] [--expect KEY_OR_NAME]...")}
	}
	deadline := time.Now().Add(*wait)
	for {
		summary, problems := loadStatus(*path, expected)
		if len(problems) == 0 || !time.Now().Before(deadline) {
			fmt.Print(summary)
			if len(problems) > 0 {
				return errors.New("not ready: " + strings.Join(problems, "; "))
			}
			fmt.Println("ready")
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// clientStatus is the part of a client's status that matters here.
type clientStatus struct {
	State  string `json:"state"`
	Error  string `json:"error"`
	Name   string `json:"name"`
	Server string `json:"server"`
}

func loadStatus(path string, expected []string) (summary string, problems []string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", []string{err.Error()}
	}
	var c clientStatus
	if json.Unmarshal(data, &c) == nil && c.State != "" {
		return c.summary(), c.problems(expected)
	}
	s, err := server.ParseStatus(data)
	if err != nil {
		return "", []string{err.Error()}
	}
	return serverSummary(s), s.Problems(expected, time.Now())
}

func (c *clientStatus) summary() string {
	s := fmt.Sprintf("state %s\n", c.State)
	if c.Error != "" {
		s += fmt.Sprintf("error %s\n", c.Error)
	}
	return s + fmt.Sprintf("client %s to %s\n", c.Name, c.Server)
}

func (c *clientStatus) problems(expected []string) []string {
	var problems []string
	if c.State != "connected" {
		problems = append(problems, strings.TrimSuffix("the client is "+c.State+": "+c.Error, ": "))
	}
	for _, name := range expected {
		if name != c.Name {
			problems = append(problems, fmt.Sprintf("this is client %s, not %s", c.Name, name))
		}
	}
	return problems
}

func serverSummary(s *server.Status) string {
	var b strings.Builder
	fmt.Fprintf(&b, "server %s, pid %d, updated %s\n", s.Mode, s.PID, s.Updated.Format(time.RFC3339))
	fmt.Fprintf(&b, "generation %d\n", s.Registry.Generation)
	for _, e := range s.Sessions {
		fmt.Fprintf(&b, "session %s %s: %s, %d lane(s), %d active, since %s\n", e.Key, e.Name, strings.Join(e.Domains, " "),
			len(e.Lanes), e.ActiveStreams, e.Since.Format(time.RFC3339))
	}
	for _, h := range s.Handover {
		holder := h.Holder
		if holder == "" {
			holder = "nobody"
		}
		fmt.Fprintf(&b, "handover %s: served by %s, %d takeover(s)\n", h.Domain, holder, h.Takeovers)
	}
	return b.String()
}

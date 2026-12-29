package app

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"io"
	"reflect"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
)

// menu is the private pipe to the menu bar app: one JSON object per line in
// both directions. The end of its input means the menu bar app is gone, also
// when it crashed, because macOS has no other signal for that.
type menu struct {
	app    *App
	out    io.Writer
	errors chan string
}

type menuCommand struct {
	Cmd      string         `json:"cmd"`
	Value    bool           `json:"value"`
	Settings legacySettings `json:"settings"`
	Path     string         `json:"path"`
	ID       string         `json:"id"`
	Target   string         `json:"target"`
}

type menuStatus struct {
	Status     client.Status   `json:"status"`
	Autostart  bool            `json:"autostart"`
	Identities []IdentityEntry `json:"identities"`
}

const menuPause = 200 * time.Millisecond // joins changes that come together

// write is the only writer. Nothing else waits for the menu bar app to read.
func (m *menu) write(ctx context.Context, quit context.CancelFunc, url string) {
	defer quit() // without a reader there is nobody left to serve
	send := func(v any) bool {
		line, err := json.Marshal(v)
		if err == nil {
			_, err = m.out.Write(append(line, '\n'))
		}
		return err == nil
	}
	changed, cancel := m.app.hub.subscribe()
	defer cancel()
	if !send(map[string]string{"url": url}) {
		return
	}
	var last menuStatus
	for {
		s := m.app.state()
		next := menuStatus{Status: s.Status, Autostart: s.Autostart, Identities: s.Identities}
		if !reflect.DeepEqual(quiet(next), quiet(last)) {
			if !send(next) {
				return
			}
			last = next
		}
		select {
		case <-ctx.Done():
			return
		case text := <-m.errors:
			if !send(map[string]string{"error": text}) {
				return
			}
		case <-changed:
			select {
			case <-ctx.Done():
				return
			case <-time.After(menuPause):
			}
		}
	}
}

// quiet removes what changes all the time and is not shown in a menu.
func quiet(s menuStatus) menuStatus {
	st := &s.Status
	st.ActiveStreams, st.BytesIn, st.BytesOut = 0, 0, 0
	st.Lanes = append([]client.Lane(nil), st.Lanes...)
	for i := range st.Lanes {
		st.Lanes[i].RTTMs = 0
	}
	return s
}

func (m *menu) read(in io.Reader, quit context.CancelFunc) {
	defer quit()
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, 64<<10)
	for lines.Scan() {
		if len(lines.Bytes()) == 0 {
			continue
		}
		var c menuCommand
		if json.Unmarshal(lines.Bytes(), &c) != nil {
			m.fail("The menu sent a command that is not valid.")
			continue
		}
		if err := m.app.doMenuCommand(c); err != nil {
			m.fail(err.Error())
		}
	}
	if err := lines.Err(); err != nil {
		m.app.log.Error("menu pipe", "error", err)
	}
}

func (a *App) doMenuCommand(c menuCommand) error {
	switch c.Cmd {
	case "start":
		return a.start()
	case "stop":
		return a.stop()
	case "autostart":
		return a.setAutostart(c.Value)
	case "import-legacy":
		return a.importLegacy(c.Settings)
	case "add-identity":
		return a.addIdentity(c.Path)
	case "use-identity":
		return a.useIdentity(c.ID, c.Target)
	case "remove-identity":
		return a.removeIdentity(c.ID)
	}
	return &userError{message: "The menu sent an unknown command."}
}

func (m *menu) fail(text string) {
	m.app.log.Warn("menu command failed", "reason", text)
	select {
	case m.errors <- text:
	default: // the menu bar app stopped reading; the log has it
	}
}

// MenuError reports why the app could not run at all. After Run has returned,
// nothing else writes to the pipe.
func MenuError(out io.Writer, err error) {
	if line, err := json.Marshal(map[string]string{"error": err.Error()}); err == nil {
		out.Write(append(line, '\n'))
	}
}

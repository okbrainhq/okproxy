package app

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	logLimit     = 1 << 20 // bytes per file
	logRotations = 4
	logKeep      = 2000     // lines in memory
	logReload    = 64 << 10 // bytes of the old file shown after a start
	logLineMax   = 4 << 10
)

// logLine is numbered so that a reader can ask for everything after a line.
type logLine struct {
	N    uint64 `json:"n"`
	Text string `json:"text"`
}

// logBook writes log lines to a rotating file and keeps the latest ones in
// memory for the page. A full disk must not disturb the tunnel, so file errors
// are only counted as a warning line in memory.
type logBook struct {
	mu      sync.Mutex
	path    string
	file    *os.File
	size    int64
	failed  bool
	lines   []logLine
	next    uint64
	changed func()
}

func openLogBook(path string, changed func()) (*logBook, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	b := &logBook{path: path, next: 1, changed: changed}
	if err := b.open(); err != nil {
		return nil, err
	}
	b.reload()
	return b, nil
}

func (b *logBook) open() error {
	f, err := os.OpenFile(b.path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	b.file, b.size = f, st.Size()
	return nil
}

// reload shows the end of the previous run.
func (b *logBook) reload() {
	from := max(b.size-logReload, 0)
	data, err := io.ReadAll(io.NewSectionReader(b.file, from, logReload))
	if err != nil {
		return
	}
	if from > 0 { // drop the line that was cut
		if _, rest, ok := bytes.Cut(data, []byte("\n")); ok {
			data = rest
		}
	}
	for line := range strings.Lines(string(data)) {
		b.keep(line)
	}
}

// Write takes exactly one line, which is how slog handlers call it.
func (b *logBook) Write(p []byte) (int, error) {
	b.mu.Lock()
	if b.file != nil && b.size > 0 && b.size+int64(len(p)) > logLimit {
		b.rotate()
	}
	if b.file != nil {
		n, err := b.file.Write(p)
		b.size += int64(n)
		if err != nil && !b.failed {
			b.keep("level=ERROR msg=" + strconv.Quote("cannot write the log file: "+err.Error()))
		}
		b.failed = err != nil
	}
	b.keep(string(p))
	b.mu.Unlock()
	b.changed()
	return len(p), nil
}

func (b *logBook) rotate() {
	b.file.Close()
	b.file = nil
	name := func(i int) string { return b.path + "." + strconv.Itoa(i) }
	for i := logRotations; i > 1; i-- {
		os.Rename(name(i-1), name(i)) // the oldest is overwritten
	}
	os.Rename(b.path, name(1))
	if err := b.open(); err != nil {
		b.keep("level=ERROR msg=" + strconv.Quote("cannot open a new log file: "+err.Error()))
	}
}

func (b *logBook) keep(text string) {
	text = strings.TrimRight(text, "\r\n")
	if text == "" {
		return
	}
	if len(text) > logLineMax {
		text = strings.ToValidUTF8(text[:logLineMax], "") + "…"
	}
	if len(b.lines) >= logKeep+logKeep/4 { // trim in batches, not on every line
		b.lines = append([]logLine(nil), b.lines[len(b.lines)-logKeep+1:]...)
	}
	b.lines = append(b.lines, logLine{b.next, strings.ToValidUTF8(text, "?")})
	b.next++
}

// after returns the kept lines that are newer than line n.
func (b *logBook) after(n uint64) []logLine {
	b.mu.Lock()
	defer b.mu.Unlock()
	count := min(uint64(len(b.lines)), b.next-1-min(n, b.next-1), logKeep)
	return append([]logLine(nil), b.lines[uint64(len(b.lines))-count:]...)
}

func (b *logBook) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(b, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.String(slog.TimeKey, a.Value.Time().Format(time.RFC3339))
			}
			return a
		},
	}))
}

func (b *logBook) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.file != nil {
		b.file.Close()
		b.file = nil
	}
}

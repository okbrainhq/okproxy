package wiretest

import (
	"errors"
	"io"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

func numbered(n int) (frames []wire.Frame) {
	for i := range n {
		frames = append(frames, wire.Frame{Stream: 1, Type: wire.TypeData, Seq: uint32(i + 1), Payload: []byte("payload")})
	}
	return frames
}

// through writes frames in pieces of the given size and returns the sequence
// numbers that arrive.
func through(t *testing.T, r Rule, frames []wire.Frame, piece int) (seqs []uint32) {
	t.Helper()
	a, b := Pair(t)
	a.SetRule(r)
	go func() {
		for p := range slices.Chunk(encode(frames), piece) {
			a.Write(p)
		}
		a.Close()
	}()
	for {
		f, err := b.Next(10 * time.Second)
		if err == io.EOF {
			return seqs
		}
		if err != nil {
			t.Fatal(err)
		}
		if string(f.Payload) != "payload" {
			t.Fatalf("payload %q", f.Payload)
		}
		seqs = append(seqs, f.Seq)
	}
}

func TestRules(t *testing.T) {
	for _, piece := range []int{1, 7, 50, 10_000} {
		if got := through(t, nil, numbered(4), piece); !slices.Equal(got, []uint32{1, 2, 3, 4}) {
			t.Errorf("no rule, pieces of %d: %v", piece, got)
		}
		odd := func(f wire.Frame) bool { return f.Seq%2 == 1 }
		if got := through(t, Drop(odd), numbered(4), piece); !slices.Equal(got, []uint32{2, 4}) {
			t.Errorf("Drop: %v", got)
		}
		if got := through(t, Duplicate(), numbered(2), piece); !slices.Equal(got, []uint32{1, 1, 2, 2}) {
			t.Errorf("Duplicate: %v", got)
		}
		frames := numbered(10)
		frames[9].Type = wire.TypeFin
		got := through(t, Shuffle(8, 1), frames, piece)
		if len(got) != 10 || slices.IsSorted(got) {
			t.Errorf("Shuffle: %v", got)
		}
		if again := through(t, Shuffle(8, 1), frames, piece); !slices.Equal(got, again) {
			t.Errorf("Shuffle is not repeatable: %v, %v", got, again)
		}
		slices.Sort(got)
		if len(slices.Compact(got)) != 10 {
			t.Errorf("Shuffle lost frames: %v", got)
		}
	}
}

func TestDelayKeepsOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := Pipe(t)
		a.SetDelay(50 * time.Millisecond)
		start := time.Now()
		frames := numbered(3)
		for i, f := range frames {
			if i == 2 {
				a.SetDelay(0) // still behind the others
			}
			if _, err := a.Write(wire.EncodeFrame(f)); err != nil {
				t.Fatal(err)
			}
		}
		if d := time.Since(start); d != 0 {
			t.Errorf("Write took %v", d)
		}
		for _, want := range frames {
			got, err := b.Next(time.Second)
			if err != nil || got.Seq != want.Seq {
				t.Fatalf("got %+v, %v", got, err)
			}
			if d := time.Since(start); d != 50*time.Millisecond {
				t.Errorf("arrived after %v", d)
			}
		}
	})
}

func TestStall(t *testing.T) {
	a, b := Pair(t)
	f := wire.EncodeFrame(numbered(1)[0])
	for name, stall := range map[string]struct {
		c  *Conn
		on func(bool)
		do func() error
	}{
		"write": {a, a.StallWrites, func() error { _, err := a.Write(f); return err }},
		"read":  {b, b.StallReads, func() error { _, err := b.Read(make([]byte, 100)); return err }},
	} {
		stall.on(true)
		stall.c.SetDeadline(time.Now().Add(10 * time.Millisecond))
		if err := stall.do(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: deadline: %v", name, err)
		}
		stall.c.SetDeadline(time.Time{})
		a.Send(numbered(1)...) // not affected; gives the reader something
		done := make(chan error, 1)
		go func() { done <- stall.do() }()
		select {
		case err := <-done:
			t.Errorf("%s: went through: %v", name, err)
		case <-time.After(20 * time.Millisecond):
		}
		stall.on(false)
		if err := <-done; err != nil {
			t.Errorf("%s: after the stall: %v", name, err)
		}
	}
	a.StallWrites(true)
	done := make(chan error, 1)
	go func() { _, err := a.Write(f); done <- err }()
	time.Sleep(5 * time.Millisecond)
	a.Close()
	if err := <-done; err == nil {
		t.Error("Write went through a closed lane")
	}
}

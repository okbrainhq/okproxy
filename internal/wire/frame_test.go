package wire_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"runtime"
	"testing"
	"testing/iotest"

	"github.com/okbrainhq/okproxy/internal/wire"
)

func TestReadFrame(t *testing.T) {
	want := []wire.Frame{
		{Stream: 1, Type: wire.TypeHeaders, Seq: 1, Payload: []byte("{}")},
		{Stream: 0, Type: wire.TypePing},
		{Stream: 1, Type: wire.TypeData, Seq: 2, Payload: bytes.Repeat([]byte("x"), wire.MaxPayload)},
	}
	var stream []byte
	for _, f := range want {
		stream = append(stream, wire.EncodeFrame(f)...)
	}
	readers := map[string]func(io.Reader) io.Reader{
		"whole":  func(r io.Reader) io.Reader { return r },
		"halves": iotest.HalfReader,
		"bytes":  iotest.OneByteReader,
		"eof":    iotest.DataErrReader,
	}
	for name, wrap := range readers {
		t.Run(name, func(t *testing.T) {
			r := wrap(bytes.NewReader(stream))
			for _, f := range want {
				got, err := wire.ReadFrame(r)
				if err != nil {
					t.Fatal(err)
				}
				equalFrame(t, got, f)
			}
			if _, err := wire.ReadFrame(r); err != io.EOF {
				t.Fatalf("at the end: %v, want EOF", err)
			}
		})
	}
	for n := 1; n < wire.HeaderSize+2; n++ {
		if _, err := wire.ReadFrame(bytes.NewReader(stream[:n])); err != io.ErrUnexpectedEOF {
			t.Fatalf("cut after %d bytes: %v, want ErrUnexpectedEOF", n, err)
		}
	}
	// INIT is read before the lane exists, so nothing behind it may be consumed.
	r := bytes.NewReader(stream)
	wire.ReadFrame(r)
	if consumed := len(stream) - r.Len(); consumed != wire.HeaderSize+2 {
		t.Fatalf("consumed %d bytes for the first frame", consumed)
	}
}

func TestOversizedFrameIsRefusedBeforeAllocation(t *testing.T) {
	for _, size := range []uint32{wire.MaxPayload + 1, 1 << 31, 0xffffffff} {
		h := wire.EncodeFrame(wire.Frame{Stream: 1, Type: wire.TypeData, Seq: 1})
		binary.BigEndian.PutUint32(h[9:], size)
		body := iotest.ErrReader(errors.New("the payload was read"))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := wire.ReadFrame(io.MultiReader(bytes.NewReader(h), body))
		runtime.ReadMemStats(&after)
		if !errors.Is(err, wire.ErrFrameTooLarge) {
			t.Fatalf("%d bytes: %v", size, err)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 256<<10 {
			t.Fatalf("%d bytes: allocated %d", size, used)
		}
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add(wire.EncodeFrame(wire.Frame{Stream: 1, Type: wire.TypeHeaders, Seq: 1, Payload: []byte("{}")}))
	f.Add(append(wire.EncodeFrame(wire.Frame{Type: wire.TypePing}), 0, 0, 0))
	f.Add([]byte{0, 0, 0, 1, 2, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		r, slow := bytes.NewReader(data), iotest.OneByteReader(bytes.NewReader(data))
		for at := 0; ; {
			got, err := wire.ReadFrame(r)
			again, err2 := wire.ReadFrame(slow)
			if (err == nil) != (err2 == nil) {
				t.Fatalf("whole: %v, byte by byte: %v", err, err2)
			}
			if err != nil {
				if at == len(data) && err != io.EOF {
					t.Fatalf("at a boundary: %v", err)
				}
				return
			}
			equalFrame(t, again, got)
			b := wire.EncodeFrame(got)
			if !bytes.Equal(b, data[at:at+len(b)]) {
				t.Fatalf("decoded %x to %+v", data[at:at+len(b)], got)
			}
			at += len(b)
		}
	})
}

// FuzzSession feeds one lane of a server and a client with arbitrary bytes.
// Whatever arrives, the budget must add up and teardown must be clean.
func FuzzSession(f *testing.F) {
	open := wire.EncodeFrame(wire.Frame{Stream: 1, Type: wire.TypeHeaders, Seq: 1, Payload: []byte("{}")})
	data := wire.EncodeFrame(wire.Frame{Stream: 1, Type: wire.TypeData, Seq: 3, Payload: []byte("late")})
	fin := wire.EncodeFrame(wire.Frame{Stream: 1, Type: wire.TypeFin, Seq: 2})
	f.Add(append(bytes.Clone(open), data...), true)
	f.Add(append(bytes.Clone(open), fin...), false)
	f.Add(append(bytes.Clone(data), open...), false)
	f.Fuzz(func(t *testing.T, input []byte, server bool) {
		role := wire.RoleClient
		if server {
			role = wire.RoleServer
		}
		s := wire.NewSession(role, wire.Limits{MaxStreams: 4, MaxStreamBytes: 200, MaxSessionBytes: 300, Credit: wire.DefaultCredit}, nil)
		var streams []*wire.Stream
		if server {
			for range 3 {
				st, _ := s.Open(false)
				streams = append(streams, st)
			}
		}
		if err := s.AddLane(wire.NewLane("a", &scripted{r: bytes.NewReader(input)})); err != nil {
			t.Fatal(err)
		}
		s.Wait() // the lane ends after the input, and the session with it
		if s.Err() == nil {
			t.Fatal("lane loss did not fail the session")
		}
		if n, bytes, waiting := s.Held(); n+bytes+waiting != 0 {
			t.Fatalf("left behind: %d streams, %d bytes, %d waiting", n, bytes, waiting)
		}
		for _, st := range streams {
			if _, err := st.Recv(t.Context()); err == nil {
				t.Fatal("Recv worked after the failure")
			}
		}
	})
}

func equalFrame(t *testing.T, got, want wire.Frame) {
	t.Helper()
	if got.Stream != want.Stream || got.Type != want.Type || got.Seq != want.Seq || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("got %s, want %s", describe(got), describe(want))
	}
}

func describe(f wire.Frame) string {
	p := f.Payload
	if len(p) > 40 {
		p = p[:40]
	}
	return hex.EncodeToString(wire.EncodeFrame(wire.Frame{Stream: f.Stream, Type: f.Type, Seq: f.Seq, Payload: p}))
}

package wire_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

// golden is testdata/golden.json: bytes written by the Node peers.
type golden struct {
	Frames []struct {
		Name          string
		Stream        uint32
		Type          byte
		Seq           uint32
		Payload, Wire string
	}
	LargeSha256                                              string
	ClientInit, ServerInit, Pong, ServerStream, ClientStream string
}

func loadGolden(t *testing.T) (g golden) {
	b, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGoldenFrames(t *testing.T) {
	g := loadGolden(t)
	if len(g.Frames) < 13 {
		t.Fatalf("only %d frames", len(g.Frames))
	}
	for _, f := range g.Frames {
		want := wire.Frame{Stream: f.Stream, Type: f.Type, Seq: f.Seq, Payload: unhex(t, f.Payload)}
		if got := hex.EncodeToString(wire.EncodeFrame(want)); got != f.Wire {
			t.Errorf("%s: encoded %s, Node %s", f.Name, got, f.Wire)
		}
		got, err := wire.ReadFrame(bytes.NewReader(unhex(t, f.Wire)))
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		equalFrame(t, got, want)
	}
	large := wire.EncodeFrame(wire.Frame{Stream: 1, Type: data, Seq: 2, Payload: pattern(wire.MaxPayload)})
	if sum := sha256.Sum256(large); hex.EncodeToString(sum[:]) != g.LargeSha256 {
		t.Error("the 1 MiB frame differs")
	}
}

func TestGoldenInit(t *testing.T) {
	g := loadGolden(t)
	nonce := strings.Repeat("ab", 32)
	check := func(name, want string, v any) {
		payload, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if got := wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: payload}); hex.EncodeToString(got) != want {
			t.Errorf("%s:\n got %q\nNode %q", name, got, unhex(t, want))
		}
	}
	check("client", g.ClientInit, wire.ClientInit{Version: wire.Version, Capability: wire.Capability, ClientSession: nonce,
		Interface: "default#1", MaxFrameSize: wire.MaxPayload, Domains: []string{"a.example.com", "b.example.com"}})
	check("server", g.ServerInit, wire.ServerInit{Version: wire.Version, Capability: wire.Capability, ClientSession: nonce,
		ServerSession: nonce, MaxFrameSize: wire.MaxPayload, MaxConcurrentStreams: 100, Domains: []string{}})
	if b, _ := json.Marshal(wire.InitReject{Error: "revoked"}); string(b) != `{"error":"revoked"}` {
		t.Errorf("reject: %s", b)
	}
}

// The same calls must put the same bytes on a lane as in Node.
func TestGoldenStreams(t *testing.T) {
	g := loadGolden(t)
	written := func(lane net.Conn, want string) {
		t.Helper()
		got := make([]byte, len(want)/2)
		lane.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(lane, got); err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != want {
			t.Fatalf("got  %x\nNode %s", got, want)
		}
	}

	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st := open(t, s, false)
	send(t, st, headers, `{"method":"GET"}`)
	send(t, st, data, "one")
	send(t, st, data, "two")
	send(t, st, fin, "")
	ws := open(t, s, false)
	send(t, ws, upgrade, `{"protocol":"websocket"}`)
	send(t, ws, data, "ws")
	ws.Abort("Public client closed connection")
	written(raw[0], g.ServerStream)

	c, raw := solo(t, wire.RoleClient, wire.Limits{}, 1)
	raw[0].Send(on(1, headers, 1, ""), on(1, fin, 2, ""), on(2, upgrade, 1, ""))
	st, ws = accept(t, c), accept(t, c)
	recv(t, st, headers)
	recv(t, st, fin)
	send(t, st, headers, `{"status":200}`)
	send(t, st, data, "answer")
	send(t, st, fin, "")
	send(t, ws, upgrade, `{"status":101}`)
	ws.Abort("Target error: ECONNRESET")
	written(raw[0], g.ClientStream)

	raw[0].Send(wire.Frame{Type: wire.TypePing})
	written(raw[0], g.Pong)
}

func nodeCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	bin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	if _, err := os.Stat("../../packages/frame-protocol"); err != nil {
		t.Skip("the Node sources are gone")
	}
	cmd := exec.Command(bin, args...)
	cmd.Stderr = os.Stderr
	return cmd
}

func TestGoldenIsCurrent(t *testing.T) {
	out, err := nodeCommand(t, "testdata/golden.js").Output()
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := os.ReadFile("testdata/golden.json"); !bytes.Equal(out, want) {
		t.Fatal("testdata/golden.json differs from what the Node sources produce now")
	}
}

// nodePeer starts testdata/peer.js and returns the lines it prints.
func nodePeer(t *testing.T, args ...string) *json.Decoder {
	t.Helper()
	cmd := nodeCommand(t, append([]string{"testdata/peer.js"}, args...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stuck := time.AfterFunc(60*time.Second, func() { cmd.Process.Kill() })
	t.Cleanup(func() {
		stdin.Close() // makes it exit
		cmd.Wait()
		stuck.Stop()
	})
	return json.NewDecoder(bufio.NewReader(stdout))
}

// A Go server against the real Node client, over two parallel lanes.
func TestNodeClient(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	out := nodePeer(t, "client", port)

	s := newSession(t, wire.RoleServer, wire.Limits{})
	serverSession := wire.NewNonce()
	var lanes []*wire.Lane
	for range 2 {
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		f, err := wire.ReadFrame(conn)
		if err != nil || f.Type != wire.TypeInit || f.Stream != 0 || f.Seq != 0 {
			t.Fatalf("first frame %+v, %v", f, err)
		}
		var hello wire.ClientInit
		if err := json.Unmarshal(f.Payload, &hello); err != nil {
			t.Fatal(err)
		}
		if hello.Version != wire.Version || hello.Capability != wire.Capability || !wire.ValidNonce(hello.ClientSession) || wire.ValidCredit(hello.Credit) {
			t.Fatalf("INIT %+v", hello)
		}
		ack, _ := json.Marshal(wire.ServerInit{Version: wire.Version, Capability: wire.Capability, ClientSession: hello.ClientSession,
			ServerSession: serverSession, MaxFrameSize: wire.MaxPayload, MaxConcurrentStreams: 100, Domains: []string{}})
		lane := wire.NewLane(hello.Interface, conn)
		lane.Preface = wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: ack})
		if err := s.AddLane(lane); err != nil {
			t.Fatal(err)
		}
		lanes = append(lanes, lane)
	}

	var wg sync.WaitGroup
	for i := range 24 {
		wg.Go(func() {
			single := i%2 == 0
			size := i * 1000
			if i < 4 {
				// Single-flow streams stay below the 4 MiB a paused Node stream may
				// hold. Multipath streams are broadcast by Node's VirtualSocket onto
				// every lane without Go's lagging-lane guard, so total concurrent
				// multi-lane traffic (these two plus the small odd streams) must stay
				// below Node's 4 MiB lane-buffer-limit even on macOS's small loopback
				// TCP buffers.
				if single {
					size = 3 << 20
				} else {
					size = 3 << 19
				}
			}
			body := pattern(size)
			got, err := exchangeNode(limited(t), s, single, body, 64<<10)
			if err != nil || !bytes.Equal(got, body) {
				t.Errorf("stream %d: %d of %d bytes, %v", i, len(got), len(body), err)
			}
		})
	}
	wg.Wait()

	ws := open(t, s, true)
	defer ws.Close()
	send(t, ws, upgrade, `{"tunnelMode":"single-flow"}`)
	recv(t, ws, upgrade)
	send(t, ws, data, "frame")
	if f := recv(t, ws, data); string(f.Payload) != "frame" {
		t.Fatalf("got %q", f.Payload)
	}

	st := open(t, s, false)
	send(t, st, headers, `{"path":"/abort"}`)
	wantAborted(t, st, "Target response closed")

	st = open(t, s, false)
	send(t, st, headers, `{}`)
	recv(t, st, headers)
	st.Abort("Stream timeout")
	var note struct {
		Cancelled uint32
		Message   string
	}
	if err := out.Decode(&note); err != nil || note.Cancelled != st.ID() || note.Message != "Stream timeout" {
		t.Fatalf("Node saw %+v, %v", note, err)
	}

	for _, l := range lanes {
		l.Ping()
	}
	eventually(t, "PONG from Node", func() bool {
		return !slices.ContainsFunc(s.Lanes(), func(l wire.LaneInfo) bool { return l.RTT == 0 })
	})
	wantAlive(t, s)

	// Closing one lane must reset the Node client.
	s.Fail("done")
	var reset struct{ Reset string }
	if err := out.Decode(&reset); err != nil || reset.Reset != "transport-lane-lost" {
		t.Fatalf("Node saw %+v, %v", reset, err)
	}
}

// A Go client that offers credit against the real Node server, which ignores
// the offer.
func TestNodeServer(t *testing.T) {
	out := nodePeer(t, "server")
	var ready struct{ Port int }
	if err := out.Decode(&ready); err != nil {
		t.Fatal(err)
	}
	hello := wire.ClientInit{Version: wire.Version, Capability: wire.Capability, ClientSession: wire.NewNonce(),
		MaxFrameSize: wire.MaxPayload, Domains: []string{}, Credit: wire.DefaultCredit}
	c := newSession(t, wire.RoleClient, wire.Limits{})
	for i := range 2 {
		conn, err := net.Dial("tcp", fmt.Sprint("127.0.0.1:", ready.Port))
		if err != nil {
			t.Fatal(err)
		}
		hello.Interface = fmt.Sprint("default#", i+1)
		payload, _ := json.Marshal(hello)
		if _, err := conn.Write(wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: payload})); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		f, err := wire.ReadFrame(conn)
		if err != nil {
			t.Fatal(err)
		}
		var ack wire.ServerInit
		if err := json.Unmarshal(f.Payload, &ack); err != nil {
			t.Fatal(err)
		}
		if ack.ClientSession != hello.ClientSession || !wire.ValidNonce(ack.ServerSession) || ack.Credit != 0 {
			t.Fatalf("ACK %+v", ack)
		}
		if err := c.AddLane(wire.NewLane(hello.Interface, conn)); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		ctx := context.Background()
		for {
			st, err := c.Accept(ctx)
			if err != nil {
				return
			}
			go serveNode(ctx, st)
		}
	}()

	var report struct {
		Results []struct {
			Path, Error string
			Same        bool
			Received    int
		}
		Lanes, Bytes, Streams int
	}
	if err := out.Decode(&report); err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 24 || report.Lanes != 2 || report.Bytes != 0 || report.Streams != 0 {
		t.Fatalf("report %+v", report)
	}
	for _, r := range report.Results {
		if r.Path == "/abort" {
			if r.Error != "Target error: ECONNRESET" {
				t.Errorf("%s: %q", r.Path, r.Error)
			}
		} else if r.Error != "" || !r.Same {
			t.Errorf("%s: same body %v, error %q", r.Path, r.Same, r.Error)
		}
	}
	wantAlive(t, c)
}

func serveNode(ctx context.Context, st *wire.Stream) {
	defer st.Close()
	first, err := st.Recv(ctx)
	if err != nil {
		return
	}
	var request struct{ Path, TunnelMode string }
	json.Unmarshal(first.Payload, &request)
	st.SetSingleFlow(request.TunnelMode == "single-flow")
	if err := st.Send(ctx, headers, []byte(`{"status":200}`)); err != nil {
		return
	}
	if request.Path == "/abort" {
		st.Abort("Target error: ECONNRESET")
		return
	}
	for {
		f, err := st.Recv(ctx)
		if err != nil || errors.Join(st.Send(ctx, f.Type, f.Payload)) != nil || f.Type == fin {
			return
		}
	}
}

// exchangeNode mirrors exchange in util_test.go, but sends the tunnelMode
// header that real peers exchange so the Node client applies the matching
// single-flow or multipath outbound mode.
func exchangeNode(ctx context.Context, s *wire.Session, single bool, body []byte, piece int) ([]byte, error) {
	st, err := s.Open(single)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	hdr := `{"tunnelMode":"multipath"}`
	if single {
		hdr = `{"tunnelMode":"single-flow"}`
	}
	sent := make(chan error, 1)
	go func() {
		sent <- func() error {
			if err := st.Send(ctx, headers, []byte(hdr)); err != nil {
				return err
			}
			for rest := body; len(rest) > 0; {
				n := min(piece, len(rest))
				if err := st.Send(ctx, data, rest[:n]); err != nil {
					return err
				}
				rest = rest[n:]
			}
			return st.Send(ctx, fin, nil)
		}()
	}()
	var got bytes.Buffer
	for {
		f, err := st.Recv(ctx)
		if err != nil {
			st.Abort("receive failed")
			return nil, errors.Join(err, <-sent)
		}
		got.Write(f.Payload)
		if f.Type == headers {
			got.Reset()
		}
		if f.Type == fin {
			return got.Bytes(), <-sent
		}
	}
}

package wire_test

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"

	"github.com/okbrainhq/okproxy/internal/wire"
)

// BenchmarkDownload sends 64 KiB DATA frames from client to server, the
// direction of a response, over one loopback connection.
func BenchmarkDownload(b *testing.B) {
	for _, conn := range []string{"tcp", "tls"} {
		for _, credit := range []int{0, wire.DefaultCredit} {
			for _, streams := range []int{1, 100} {
				b.Run(fmt.Sprintf("%s/credit=%t/streams=%d", conn, credit > 0, streams), func(b *testing.B) {
					var near, far net.Conn
					if conn == "tls" {
						near, far = tlsPair(b)
					} else {
						near, far = tcpPair(b)
					}
					l := wire.Limits{Credit: credit}
					s, c := newSession(b, wire.RoleServer, l), newSession(b, wire.RoleClient, l)
					join(b, s, c, "a", near, far)
					download(b, s, c, streams, 64<<10)
				})
			}
		}
	}
}

// BenchmarkRequest is one small request and response, each a HEADERS, a DATA
// and a FIN frame.
func BenchmarkRequest(b *testing.B) {
	near, far := tcpPair(b)
	l := wire.Limits{MaxSessionStreams: 1 << 30} // the default would end the session after 65,536 requests
	s, c := newSession(b, wire.RoleServer, l), newSession(b, wire.RoleClient, l)
	join(b, s, c, "a", near, far)
	go echo(c)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := exchange(context.Background(), s, false, []byte("body"), 4); err != nil {
			b.Fatal(err)
		}
	}
}

func download(b *testing.B, s, c *wire.Session, streams, size int) {
	ctx := context.Background()
	body := pattern(size)
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	var wg sync.WaitGroup
	for i := range streams {
		n := b.N / streams
		if i < b.N%streams {
			n++
		}
		st := open(b, s, false)
		send(b, st, headers, "")
		wg.Go(func() {
			defer st.Close()
			for {
				f, err := st.Recv(ctx)
				if err != nil {
					b.Error(err)
					return
				}
				if f.Type == fin {
					return
				}
			}
		})
		peer := accept(b, c)
		wg.Go(func() {
			err := peer.Send(ctx, headers, []byte(`{"status":400}`)) // may end before the request does
			for range n {
				if err == nil {
					err = peer.Send(ctx, data, body)
				}
			}
			if err == nil {
				err = peer.Send(ctx, fin, nil)
			}
			if err != nil {
				b.Error(err)
			}
		})
	}
	wg.Wait()
}

func tcpPair(b *testing.B) (net.Conn, net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	near, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	far, err := ln.Accept()
	if err != nil {
		b.Fatal(err)
	}
	return near, far
}

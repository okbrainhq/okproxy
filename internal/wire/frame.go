package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Frame types. Types 1 to 9 are protocol v2 as spoken by the Node peers.
const (
	TypeHeaders  byte = 0x01
	TypeData     byte = 0x02
	TypeFin      byte = 0x03
	TypeError    byte = 0x04
	TypeInit     byte = 0x05
	TypePing     byte = 0x06
	TypePong     byte = 0x07
	TypeUpgrade  byte = 0x08
	TypeResetSeq byte = 0x09 // reserved; receiving it fails the session
	TypeWindow   byte = 0x0a // credit extension, only after both sides agreed
)

const (
	HeaderSize  = 13
	MaxPayload  = 1 << 20
	MaxStreamID = 0x7fffffff
)

// maxSeq is the last sequence number a stream may use. Numbers never wrap.
const maxSeq = 0xffffff0f

// ErrFrameTooLarge reports a payload above MaxPayload.
var ErrFrameTooLarge = errors.New("wire: frame too large")

// Frame is one protocol frame. Stream 0 carries lane control frames.
type Frame struct {
	Stream  uint32
	Type    byte
	Seq     uint32
	Payload []byte
}

// EncodeFrame returns the wire form of f: stream ID, type, sequence number and
// payload length (big endian), then the payload.
func EncodeFrame(f Frame) []byte {
	b := make([]byte, HeaderSize+len(f.Payload))
	binary.BigEndian.PutUint32(b[0:], f.Stream)
	b[4] = f.Type
	binary.BigEndian.PutUint32(b[5:], f.Seq)
	binary.BigEndian.PutUint32(b[9:], uint32(len(f.Payload)))
	copy(b[HeaderSize:], f.Payload)
	return b
}

// ReadFrame reads exactly one frame and never a byte more, so the reader can be
// handed over between frames. The length is checked before anything is
// allocated. It returns io.EOF only at a frame boundary.
func ReadFrame(r io.Reader) (Frame, error) {
	var h [HeaderSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	f := Frame{
		Stream: binary.BigEndian.Uint32(h[0:]),
		Type:   h[4],
		Seq:    binary.BigEndian.Uint32(h[5:]),
	}
	n := binary.BigEndian.Uint32(h[9:])
	if n > MaxPayload {
		return Frame{}, fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, n)
	}
	if n == 0 {
		return f, nil
	}
	f.Payload = make([]byte, n)
	if _, err := io.ReadFull(r, f.Payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	return f, nil
}

func isOpening(typ byte) bool { return typ == TypeHeaders || typ == TypeUpgrade }

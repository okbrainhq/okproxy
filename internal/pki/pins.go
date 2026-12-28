package pki

import (
	"encoding/hex"
	"errors"
	"slices"
)

// maxServerPins allows a planned key change: the current keys and the next ones.
const maxServerPins = 2

// ServerPin names the two public keys of one tunnel server by their KeyHash.
// A client accepts only servers whose keys are both in one of its pins. The CA
// alone is not enough, so a stolen CA key cannot be used to forge a server.
type ServerPin struct{ PQ, Classic [48]byte }

// checkPins applies the rule for identities and registry entries: clients have
// one or two pins, servers have none.
func checkPins(role string, pins []ServerPin) error {
	if role != RoleClient {
		if len(pins) != 0 {
			return errors.New("only a client can have pinned server keys")
		}
		return nil
	}
	if len(pins) == 0 || len(pins) > maxServerPins {
		return errors.New("a client needs the pinned keys of one or two servers")
	}
	for i, p := range pins {
		if p.PQ == ([48]byte{}) || p.Classic == ([48]byte{}) {
			return errors.New("missing hash of a pinned server key")
		}
		// Every issuance makes two new keys, so two pins never share one.
		if slices.ContainsFunc(pins[:i], p.sharesKey) {
			return errors.New("a server key is pinned twice")
		}
	}
	return nil
}

func (p ServerPin) sharesKey(o ServerPin) bool { return p.PQ == o.PQ || p.Classic == o.Classic }

// pinFile is the form of a pin in identity and registry files.
type pinFile struct {
	PQ      string `json:"pqKeySHA384"`
	Classic string `json:"classicKeySHA384"`
}

func encodePins(pins []ServerPin) []pinFile {
	out := []pinFile{}
	for _, p := range pins {
		out = append(out, pinFile{hex.EncodeToString(p.PQ[:]), hex.EncodeToString(p.Classic[:])})
	}
	return out
}

func decodePins(in []pinFile) ([]ServerPin, error) {
	var out []ServerPin
	for _, f := range in {
		p, err := f.decode()
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func (f pinFile) decode() (p ServerPin, err error) {
	for _, h := range []struct {
		out *[48]byte
		hex string
	}{{&p.PQ, f.PQ}, {&p.Classic, f.Classic}} {
		b, err := hex.DecodeString(h.hex)
		if err != nil || len(b) != len(h.out) {
			return ServerPin{}, errors.New("bad key hash")
		}
		copy(h.out[:], b)
	}
	return p, nil
}

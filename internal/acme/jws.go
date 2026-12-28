package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
)

var b64 = base64.RawURLEncoding

// jwk holds the public account key. The fields are in the order RFC 7638
// requires, so its JSON encoding is also the thumbprint input.
type jwk struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// coordinateSize is the byte length of a P-384 coordinate and of r and s.
const coordinateSize = 48

func publicJWK(key *ecdsa.PublicKey) (jwk, error) {
	if key.Curve != elliptic.P384() {
		return jwk{}, errors.New("acme: the account key must be P-384")
	}
	point, err := key.Bytes() // 0x04 || X || Y
	if err != nil {
		return jwk{}, err
	}
	return jwk{
		Crv: "P-384",
		Kty: "EC",
		X:   b64.EncodeToString(point[1 : 1+coordinateSize]),
		Y:   b64.EncodeToString(point[1+coordinateSize:]),
	}, nil
}

// thumbprint is the RFC 7638 SHA-256 thumbprint used in key authorizations.
func (k jwk) thumbprint() (string, error) {
	data, err := json.Marshal(k)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return b64.EncodeToString(sum[:]), nil
}

type protectedHeader struct {
	Alg   string `json:"alg"`
	Nonce string `json:"nonce"`
	URL   string `json:"url"`
	JWK   *jwk   `json:"jwk,omitempty"` // newAccount only
	KID   string `json:"kid,omitempty"` // everything else
}

type flattenedJWS struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// signJWS returns a flattened JWS. An empty payload makes a POST-as-GET.
func signJWS(key *ecdsa.PrivateKey, header protectedHeader, payload []byte) ([]byte, error) {
	header.Alg = "ES384"
	protected, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	msg := flattenedJWS{Protected: b64.EncodeToString(protected), Payload: b64.EncodeToString(payload)}
	digest := sha512.Sum384([]byte(msg.Protected + "." + msg.Payload))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	// RFC 7518: fixed-width r || s, not the ASN.1 form TLS uses.
	sig := make([]byte, 2*coordinateSize)
	r.FillBytes(sig[:coordinateSize])
	s.FillBytes(sig[coordinateSize:])
	msg.Signature = b64.EncodeToString(sig)
	return json.Marshal(msg)
}

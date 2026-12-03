package e2ee

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
)

// why: the relay cannot add rules to a 2.1 body, which only Phala opens, so the device asks for them sealed to its own
// key under the labels of the wm-prompt comment the web app already opens. A low-order key makes the exchange fail.
func SealForDevice(clientKey, nonce string, timestamp int64, model, text string) (string, error) {
	p := Params{suite: X25519, clientKey: clientKey, nonce: nonce, ts: timestamp}
	if suite, ok := suiteOfKey(clientKey); !ok || suite != X25519 {
		return "", ErrInvalidKey
	}
	if len(nonce) != nonceHexLen || !isHex(nonce) {
		return "", ErrInvalidNonce
	}
	key, err := p.ClientX25519()
	if err != nil {
		return "", ErrInvalidKey
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	if _, err := probe.ECDH(key); err != nil {
		return "", ErrInvalidKey
	}
	return Seal(key, p.PromptAAD(strings.TrimSpace(model)), []byte(text))
}

package taskrun

import (
	"bytes"
	"crypto/hpke"
	"testing"
)

func TestADeviceKeyListMayHoldX25519AndXWingKeysAndRefusesAKeyThatIsNeither(t *testing.T) {
	k, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	xwing := PublicKey(k.PublicKey().Bytes())
	x25519 := deviceKey(t)
	for name, c := range map[string]struct {
		keys []PublicKey
		ok   bool
	}{
		"an X-Wing key":              {[]PublicKey{xwing}, true},
		"both suites":                {[]PublicKey{x25519, xwing}, true},
		"an X-Wing key twice":        {[]PublicKey{xwing, xwing}, false},
		"an X-Wing key that is junk": {[]PublicKey{PublicKey(bytes.Repeat([]byte{0xff}, XWingKeySize))}, false},
		"a key of another length":    {[]PublicKey{PublicKey(make([]byte, 64))}, false},
		"a low-order X25519 key":     {[]PublicKey{PublicKey(make([]byte, X25519KeySize))}, false},
	} {
		if got := keysUsable(c.keys); got != c.ok {
			t.Errorf("%s: usable %t, want %t", name, got, c.ok)
		}
	}
}

package rekorv2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	cosignatureAlg        = 0x04
	cosignatureMLDSA44Alg = 0x06
	mldsa44PublicKeySize  = 1312
	mldsa44SignatureSize  = 2420
	cosignedSubtreeLabel  = "subtree/v1\n\x00"
)

type Witness struct {
	Name     string
	Operator string
	alg      byte
	rawKey   []byte
	edKey    ed25519.PublicKey
	mldsaKey *mldsa.PublicKey
	hash     [4]byte
}

func ParseWitness(vkey, operator string) (Witness, error) {
	name, rest, ok1 := strings.Cut(vkey, "+")
	hashHex, keyB64, ok2 := strings.Cut(rest, "+")
	if !ok1 || !ok2 || !validName(name) || operator == "" {
		return Witness{}, fmt.Errorf("rekorv2: %q is not a verifier key with an operator", vkey)
	}
	raw, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(raw) < 2 {
		return Witness{}, fmt.Errorf("rekorv2: the key of %s is not a cosignature/v1 Ed25519 or ML-DSA-44 key", name)
	}
	w := Witness{Name: name, Operator: operator, alg: raw[0], rawKey: bytes.Clone(raw[1:])}
	switch raw[0] {
	case cosignatureAlg:
		if len(raw) != 1+ed25519.PublicKeySize {
			return Witness{}, fmt.Errorf("rekorv2: the key of %s is not a cosignature/v1 Ed25519 or ML-DSA-44 key", name)
		}
		w.edKey = ed25519.PublicKey(w.rawKey)
	case cosignatureMLDSA44Alg:
		if len(raw) != 1+mldsa44PublicKeySize || !validCosignerName(name) {
			return Witness{}, fmt.Errorf("rekorv2: the key of %s is not a cosignature/v1 Ed25519 or ML-DSA-44 key", name)
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), w.rawKey)
		if err != nil {
			return Witness{}, fmt.Errorf("rekorv2: the key of %s is not a valid ML-DSA-44 key: %w", name, err)
		}
		w.mldsaKey = pk
	default:
		return Witness{}, fmt.Errorf("rekorv2: the key of %s is not a cosignature/v1 Ed25519 or ML-DSA-44 key", name)
	}
	w.hash = keyHash(name, w.alg, w.rawKey)
	if hashHex != hex.EncodeToString(w.hash[:]) {
		return Witness{}, fmt.Errorf("rekorv2: the key hash of %s is not its key's", name)
	}
	return w, nil
}

func validCosignerName(name string) bool {
	if len(name) == 0 || len(name) > 255 {
		return false
	}
	for i := range len(name) {
		if name[i] < 0x20 {
			return false
		}
	}
	return true
}

func keyHash(name string, alg byte, key []byte) [4]byte {
	h := sha256.Sum256(append([]byte(name+"\n"+string([]byte{alg})), key...))
	return [4]byte(h[:4])
}

func cosignedSubtreeMessage(cosignerName string, seconds uint64, origin string, size uint64, root [32]byte) ([]byte, bool) {
	if !validCosignerName(cosignerName) || !validCosignerName(origin) {
		return nil, false
	}
	msg := make([]byte, 0, len(cosignedSubtreeLabel)+1+len(cosignerName)+8+1+len(origin)+8+8+32)
	msg = append(msg, cosignedSubtreeLabel...)
	msg = append(msg, byte(len(cosignerName)))
	msg = append(msg, cosignerName...)
	msg = binary.BigEndian.AppendUint64(msg, seconds)
	msg = append(msg, byte(len(origin)))
	msg = append(msg, origin...)
	msg = binary.BigEndian.AppendUint64(msg, 0)
	msg = binary.BigEndian.AppendUint64(msg, size)
	msg = append(msg, root[:]...)
	return msg, true
}

func (w Witness) verify(ct checkpointText, text []byte, sig []byte) (time.Time, bool) {
	if len(sig) < 8 {
		return time.Time{}, false
	}
	seconds := binary.BigEndian.Uint64(sig[:8])
	if seconds > 1<<62 {
		return time.Time{}, false
	}
	switch w.alg {
	case cosignatureAlg:
		if len(sig) != 8+ed25519.SignatureSize {
			return time.Time{}, false
		}
		msg := append([]byte("cosignature/v1\ntime "+strconv.FormatUint(seconds, 10)+"\n"), text...)
		if !ed25519.Verify(w.edKey, msg, sig[8:]) {
			return time.Time{}, false
		}
		return time.Unix(int64(seconds), 0).UTC(), true
	case cosignatureMLDSA44Alg:
		if seconds == 0 || len(sig) != 8+mldsa44SignatureSize {
			return time.Time{}, false
		}
		msg, ok := cosignedSubtreeMessage(w.Name, seconds, ct.origin, ct.size, ct.root)
		if !ok || mldsa.Verify(w.mldsaKey, msg, sig[8:], nil) != nil {
			return time.Time{}, false
		}
		return time.Unix(int64(seconds), 0).UTC(), true
	default:
		return time.Time{}, false
	}
}

// WitnessPolicy is k and the witnesses whose cosignatures may count. Its
// zero value counts nothing and accepts no checkpoint.
type WitnessPolicy struct {
	k         int
	witnesses []Witness
}

// NewWitnessPolicy refuses k < 1, one name under two operators, a key
// listed twice, and a k above the number of operators, which no checkpoint
// could meet. One name may have several keys, as during a key rotation,
// and it still counts once.
func NewWitnessPolicy(k int, witnesses ...Witness) (WitnessPolicy, error) {
	if k < 1 {
		return WitnessPolicy{}, fmt.Errorf("rekorv2: k is %d", k)
	}
	operatorOf := map[string]string{}
	operators := map[string]bool{}
	for i, w := range witnesses {
		if len(w.rawKey) == 0 {
			return WitnessPolicy{}, fmt.Errorf("rekorv2: witness %d was not made by ParseWitness", i)
		}
		if op, ok := operatorOf[w.Name]; ok && op != w.Operator {
			return WitnessPolicy{}, fmt.Errorf("rekorv2: %s is listed under %s and %s", w.Name, op, w.Operator)
		}
		if slices.ContainsFunc(witnesses[:i], func(v Witness) bool { return v.alg == w.alg && bytes.Equal(v.rawKey, w.rawKey) }) {
			return WitnessPolicy{}, fmt.Errorf("rekorv2: a key of %s is listed twice", w.Name)
		}
		operatorOf[w.Name] = w.Operator
		operators[w.Operator] = true
	}
	if k > len(operators) {
		return WitnessPolicy{}, fmt.Errorf("rekorv2: k is %d and only %d operators are listed", k, len(operators))
	}
	return WitnessPolicy{k: k, witnesses: slices.Clone(witnesses)}, nil
}

// K is the number of counted cosigners a checkpoint needs.
func (p WitnessPolicy) K() int { return p.k }

// Cosigner is one counted cosignature.
type Cosigner struct {
	Name     string
	Operator string
	// Time is the witness's signed time of cosigning.
	Time time.Time
}

func (p WitnessPolicy) count(ct checkpointText, text []byte, sigs []noteSig) []Cosigner {
	earliest := map[string]Cosigner{}
	for _, s := range sigs {
		p.countLine(earliest, ct, text, s)
	}
	counted := make([]Cosigner, 0, len(earliest))
	for _, c := range earliest {
		counted = append(counted, c)
	}
	slices.SortFunc(counted, func(a, b Cosigner) int {
		if c := a.Time.Compare(b.Time); c != 0 {
			return c
		}
		return strings.Compare(a.Operator, b.Operator)
	})
	return counted
}

func (p WitnessPolicy) countLine(earliest map[string]Cosigner, ct checkpointText, text []byte, s noteSig) {
	for _, w := range p.witnesses {
		if w.Name != s.name || w.hash != s.hash {
			continue
		}
		t, ok := w.verify(ct, text, s.sig)
		if !ok {
			continue
		}
		if c, seen := earliest[w.Operator]; !seen || t.Before(c.Time) {
			earliest[w.Operator] = Cosigner{Name: w.Name, Operator: w.Operator, Time: t}
		}
	}
}

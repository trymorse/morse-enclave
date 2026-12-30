package morseusage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	domain         = "morse/usage/v1"
	Header         = "X-Morse-Usage"
	Path           = "/v1/usage/"
	ReceiptVersion = "morse/host-receipt/v1"
	ReceiptPath    = "/v1/receipt/"
)

var (
	ErrUnreadable        = errors.New("morseusage: the usage statement is not in its one written form")
	ErrSignature         = errors.New("morseusage: the attested host's key did not sign this usage")
	ErrOther             = errors.New("morseusage: the usage is of another request or reply")
	ErrImpossible        = errors.New("morseusage: the usage counts more than the request allows")
	ErrReceiptUnreadable = errors.New("morseusage: the host receipt is not in its one written form")
	ErrReceiptKey        = errors.New("morseusage: the host receipt names another signing key")
	ErrReceiptSignature  = errors.New("morseusage: the attested host's key did not sign this receipt")
	ErrReceiptOther      = errors.New("morseusage: the host receipt is of another exchange")
	ErrReceiptHash       = errors.New("morseusage: the host receipt hashes do not match the opened exchange")
)

type Ending string

const (
	Finished Ending = "finished"
	Cut      Ending = "cut"
)

type Exchange struct {
	Request [sha256.Size]byte
	Reply   [sha256.Size]byte
	Model   string
}

func RequestOf(encapsulated []byte) [sha256.Size]byte { return sha256.Sum256(encapsulated) }

type Counts struct {
	Prompt     int
	Completion int
	Cached     int
}

type Statement struct {
	Exchange
	Counts
	Ending Ending
}

func (s Statement) text() string {
	return strings.Join([]string{
		"request=" + hex.EncodeToString(s.Request[:]),
		"reply=" + hex.EncodeToString(s.Reply[:]),
		"model=" + hex.EncodeToString([]byte(s.Model)),
		"prompt=" + strconv.Itoa(s.Prompt),
		"completion=" + strconv.Itoa(s.Completion),
		"cached=" + strconv.Itoa(s.Cached),
		"ending=" + string(s.Ending),
	}, ",")
}

func signed(text string) []byte { return []byte(domain + "\x00" + text) }

func (s Statement) Sign(key ed25519.PrivateKey) string {
	text := s.text()
	return text + ",sig=" + hex.EncodeToString(ed25519.Sign(key, signed(text)))
}

type Bounds struct {
	Exchange
	MaxCompletion int
}

func Verify(value string, key ed25519.PublicKey, want Bounds) (Statement, error) {
	text, sigHex, ok := strings.Cut(value, ",sig=")
	sig, err := hex.DecodeString(sigHex)
	if !ok || err != nil || hex.EncodeToString(sig) != sigHex {
		return Statement{}, ErrUnreadable
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signed(text), sig) {
		return Statement{}, ErrSignature
	}
	s, err := parse(text)
	if err != nil {
		return Statement{}, err
	}
	if s.Exchange != want.Exchange {
		return Statement{}, ErrOther
	}
	if s.Cached > s.Prompt || s.Completion > want.MaxCompletion {
		return Statement{}, ErrImpossible
	}
	return s, nil
}

var fieldNames = [...]string{"request", "reply", "model", "prompt", "completion", "cached", "ending"}

func parse(text string) (Statement, error) {
	parts := strings.Split(text, ",")
	if len(parts) != len(fieldNames) {
		return Statement{}, ErrUnreadable
	}
	values := make([]string, len(parts))
	for i, part := range parts {
		value, ok := strings.CutPrefix(part, fieldNames[i]+"=")
		if !ok {
			return Statement{}, ErrUnreadable
		}
		values[i] = value
	}
	var s Statement
	request, errRequest := hex.DecodeString(values[0])
	reply, errReply := hex.DecodeString(values[1])
	model, errModel := hex.DecodeString(values[2])
	if errors.Join(errRequest, errReply, errModel) != nil || len(request) != sha256.Size || len(reply) != sha256.Size {
		return Statement{}, ErrUnreadable
	}
	s.Exchange = Exchange{Request: [sha256.Size]byte(request), Reply: [sha256.Size]byte(reply), Model: string(model)}
	for i, into := range []*int{&s.Prompt, &s.Completion, &s.Cached} {
		n, err := strconv.Atoi(values[3+i])
		if err != nil || n < 0 {
			return Statement{}, ErrUnreadable
		}
		*into = n
	}
	switch s.Ending = Ending(values[6]); s.Ending {
	case Finished, Cut:
	default:
		return Statement{}, fmt.Errorf("%w: ending %q", ErrUnreadable, values[6])
	}
	if s.text() != text {
		return Statement{}, ErrUnreadable
	}
	return s, nil
}

type Receipt struct {
	Exchange
	RequestSHA256  [sha256.Size]byte
	ResponseSHA256 [sha256.Size]byte
	Ending         Ending
}

type SignedReceipt struct {
	Version        string `json:"version"`
	Request        string `json:"request"`
	Reply          string `json:"reply"`
	Model          string `json:"model"`
	RequestSHA256  string `json:"request_sha256"`
	ResponseSHA256 string `json:"response_sha256"`
	Ending         Ending `json:"ending"`
	SigningKey     string `json:"signing_key"`
	Signature      string `json:"signature"`
	Usage          string `json:"usage"`
}

type ReceiptBounds struct {
	Bounds
	RequestSHA256  [sha256.Size]byte
	ResponseSHA256 [sha256.Size]byte
	Ending         Ending
}

func (r Receipt) text() string {
	return strings.Join([]string{
		"request=" + hex.EncodeToString(r.Request[:]),
		"reply=" + hex.EncodeToString(r.Reply[:]),
		"model=" + hex.EncodeToString([]byte(r.Model)),
		"request_sha256=" + hex.EncodeToString(r.RequestSHA256[:]),
		"response_sha256=" + hex.EncodeToString(r.ResponseSHA256[:]),
		"ending=" + string(r.Ending),
	}, ",")
}

func receiptSigned(text string) []byte { return []byte(ReceiptVersion + "\x00" + text) }

func (r Receipt) Sign(key ed25519.PrivateKey, usage string) SignedReceipt {
	text := r.text()
	var pub []byte
	if len(key) == ed25519.PrivateKeySize {
		pub = key[ed25519.SeedSize:]
	}
	return SignedReceipt{
		Version:        ReceiptVersion,
		Request:        hex.EncodeToString(r.Request[:]),
		Reply:          hex.EncodeToString(r.Reply[:]),
		Model:          r.Model,
		RequestSHA256:  hex.EncodeToString(r.RequestSHA256[:]),
		ResponseSHA256: hex.EncodeToString(r.ResponseSHA256[:]),
		Ending:         r.Ending,
		SigningKey:     hex.EncodeToString(pub),
		Signature:      hex.EncodeToString(ed25519.Sign(key, receiptSigned(text))),
		Usage:          usage,
	}
}

func decodeLowerHex(text string, size int) ([]byte, bool) {
	if len(text) != size*2 {
		return nil, false
	}
	raw, err := hex.DecodeString(text)
	if err != nil || hex.EncodeToString(raw) != text {
		return nil, false
	}
	return raw, true
}

func parseSignedReceipt(raw []byte) (SignedReceipt, Receipt, []byte, []byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var sr SignedReceipt
	if err := dec.Decode(&sr); err != nil || dec.More() {
		return SignedReceipt{}, Receipt{}, nil, nil, ErrReceiptUnreadable
	}
	if sr.Version != ReceiptVersion || sr.Model == "" {
		return SignedReceipt{}, Receipt{}, nil, nil, ErrReceiptUnreadable
	}
	if sr.Ending != Finished && sr.Ending != Cut {
		return SignedReceipt{}, Receipt{}, nil, nil, ErrReceiptUnreadable
	}
	req, ok1 := decodeLowerHex(sr.Request, sha256.Size)
	rep, ok2 := decodeLowerHex(sr.Reply, sha256.Size)
	reqHash, ok3 := decodeLowerHex(sr.RequestSHA256, sha256.Size)
	respHash, ok4 := decodeLowerHex(sr.ResponseSHA256, sha256.Size)
	pub, ok5 := decodeLowerHex(sr.SigningKey, ed25519.PublicKeySize)
	sig, ok6 := decodeLowerHex(sr.Signature, ed25519.SignatureSize)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return SignedReceipt{}, Receipt{}, nil, nil, ErrReceiptUnreadable
	}
	r := Receipt{
		Exchange:       Exchange{Request: [sha256.Size]byte(req), Reply: [sha256.Size]byte(rep), Model: sr.Model},
		RequestSHA256:  [sha256.Size]byte(reqHash),
		ResponseSHA256: [sha256.Size]byte(respHash),
		Ending:         sr.Ending,
	}
	return sr, r, pub, sig, nil
}

// why: verify signing key and signature before comparing exchange fields or hashes so forged receipts never look like hash mismatches.
func VerifyReceipt(raw []byte, key ed25519.PublicKey, want ReceiptBounds) (Receipt, Statement, error) {
	sr, r, pub, sig, err := parseSignedReceipt(raw)
	if err != nil {
		return Receipt{}, Statement{}, err
	}
	if len(key) != ed25519.PublicKeySize || !bytes.Equal(pub, key) {
		return Receipt{}, Statement{}, ErrReceiptKey
	}
	if !ed25519.Verify(key, receiptSigned(r.text()), sig) {
		return Receipt{}, Statement{}, ErrReceiptSignature
	}
	if r.Exchange != want.Exchange || r.Ending != want.Ending {
		return Receipt{}, Statement{}, ErrReceiptOther
	}
	if r.RequestSHA256 != want.RequestSHA256 || r.ResponseSHA256 != want.ResponseSHA256 {
		return Receipt{}, Statement{}, ErrReceiptHash
	}
	stmt, err := Verify(sr.Usage, key, want.Bounds)
	if err != nil {
		return Receipt{}, Statement{}, err
	}
	if stmt.Ending != want.Ending {
		return Receipt{}, Statement{}, ErrOther
	}
	return r, stmt, nil
}

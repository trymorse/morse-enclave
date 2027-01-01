package morseusage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	domain               = "morse/usage/v1"
	domainV2             = "morse/usage/v2"
	Header               = "X-Morse-Usage"
	Path                 = "/v1/usage/"
	ReceiptVersion       = "morse/host-receipt/v1"
	ReceiptVersionV2     = "morse/host-receipt/v2"
	ReceiptPath          = "/v1/receipt/"
	MLDSA65PublicKeySize = 1952
	MLDSA65SignatureSize = 3309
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

func (s Statement) textV2() string { return "v=2," + s.text() }

func signed(text string) []byte { return []byte(domain + "\x00" + text) }

func signedV2(text string) []byte { return []byte(domainV2 + "\x00" + text) }

func (s Statement) Sign(key ed25519.PrivateKey) string {
	text := s.text()
	return text + ",sig=" + hex.EncodeToString(ed25519.Sign(key, signed(text)))
}

func (s Statement) SignMLDSA65(key *mldsa.PrivateKey) (string, error) {
	text := s.textV2()
	sig, err := key.Sign(nil, signedV2(text), nil)
	if err != nil {
		return "", err
	}
	return text + ",sig=" + base64.RawURLEncoding.EncodeToString(sig), nil
}

type Bounds struct {
	Exchange
	MaxCompletion int
}

func verifySignedV2(text, sigText string, key []byte) (Statement, error) {
	sig, decErr := base64.RawURLEncoding.Strict().DecodeString(sigText)
	if decErr != nil || len(sig) != MLDSA65SignatureSize {
		return Statement{}, ErrUnreadable
	}
	if len(key) != MLDSA65PublicKeySize {
		return Statement{}, ErrSignature
	}
	pub, pkErr := mldsa.NewPublicKey(mldsa.MLDSA65(), key)
	if pkErr != nil || mldsa.Verify(pub, signedV2(text), sig, nil) != nil {
		return Statement{}, ErrSignature
	}
	return parseV2(text)
}

func verifySignedV1(text, sigText string, key []byte) (Statement, error) {
	sig, decErr := hex.DecodeString(sigText)
	if decErr != nil || hex.EncodeToString(sig) != sigText {
		return Statement{}, ErrUnreadable
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(key), signed(text), sig) {
		return Statement{}, ErrSignature
	}
	return parse(text)
}

func Verify(value string, key []byte, want Bounds) (Statement, error) {
	text, sigText, ok := strings.Cut(value, ",sig=")
	if !ok {
		return Statement{}, ErrUnreadable
	}
	var s Statement
	var err error
	if strings.HasPrefix(text, "v=2,") {
		s, err = verifySignedV2(text, sigText, key)
	} else {
		s, err = verifySignedV1(text, sigText, key)
	}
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

func parseV2(text string) (Statement, error) {
	body, ok := strings.CutPrefix(text, "v=2,")
	if !ok {
		return Statement{}, ErrUnreadable
	}
	s, err := parse(body)
	if err != nil {
		return Statement{}, err
	}
	if s.textV2() != text {
		return Statement{}, ErrUnreadable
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

func receiptSignedV2(text string) []byte { return []byte(ReceiptVersionV2 + "\x00" + text) }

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

func (r Receipt) SignMLDSA65(key *mldsa.PrivateKey, usage string) (SignedReceipt, error) {
	text := r.text()
	sig, err := key.Sign(nil, receiptSignedV2(text), nil)
	if err != nil {
		return SignedReceipt{}, err
	}
	return SignedReceipt{
		Version:        ReceiptVersionV2,
		Request:        hex.EncodeToString(r.Request[:]),
		Reply:          hex.EncodeToString(r.Reply[:]),
		Model:          r.Model,
		RequestSHA256:  hex.EncodeToString(r.RequestSHA256[:]),
		ResponseSHA256: hex.EncodeToString(r.ResponseSHA256[:]),
		Ending:         r.Ending,
		SigningKey:     base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		Signature:      base64.RawURLEncoding.EncodeToString(sig),
		Usage:          usage,
	}, nil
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

func decodeRawBase64URL(text string, size int) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) != size {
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
	if sr.Model == "" || (sr.Ending != Finished && sr.Ending != Cut) {
		return SignedReceipt{}, Receipt{}, nil, nil, ErrReceiptUnreadable
	}
	req, ok1 := decodeLowerHex(sr.Request, sha256.Size)
	rep, ok2 := decodeLowerHex(sr.Reply, sha256.Size)
	reqHash, ok3 := decodeLowerHex(sr.RequestSHA256, sha256.Size)
	respHash, ok4 := decodeLowerHex(sr.ResponseSHA256, sha256.Size)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return SignedReceipt{}, Receipt{}, nil, nil, ErrReceiptUnreadable
	}
	var pub, sig []byte
	var ok5, ok6 bool
	switch sr.Version {
	case ReceiptVersion:
		pub, ok5 = decodeLowerHex(sr.SigningKey, ed25519.PublicKeySize)
		sig, ok6 = decodeLowerHex(sr.Signature, ed25519.SignatureSize)
	case ReceiptVersionV2:
		pub, ok5 = decodeRawBase64URL(sr.SigningKey, MLDSA65PublicKeySize)
		sig, ok6 = decodeRawBase64URL(sr.Signature, MLDSA65SignatureSize)
	default:
		return SignedReceipt{}, Receipt{}, nil, nil, ErrReceiptUnreadable
	}
	if !ok5 || !ok6 {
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

func verifyReceiptSignature(version string, r Receipt, pub, sig, key []byte) error {
	switch version {
	case ReceiptVersion:
		if len(key) != ed25519.PublicKeySize || !bytes.Equal(pub, key) {
			return ErrReceiptKey
		}
		if !ed25519.Verify(ed25519.PublicKey(key), receiptSigned(r.text()), sig) {
			return ErrReceiptSignature
		}
		return nil
	case ReceiptVersionV2:
		if len(key) != MLDSA65PublicKeySize || !bytes.Equal(pub, key) {
			return ErrReceiptKey
		}
		pk, pkErr := mldsa.NewPublicKey(mldsa.MLDSA65(), key)
		if pkErr != nil || mldsa.Verify(pk, receiptSignedV2(r.text()), sig, nil) != nil {
			return ErrReceiptSignature
		}
		return nil
	default:
		return ErrReceiptUnreadable
	}
}

// why: verify signing key and signature before comparing exchange fields or hashes so forged receipts never look like hash mismatches.
func VerifyReceipt(raw []byte, key []byte, want ReceiptBounds) (Receipt, Statement, error) {
	sr, r, pub, sig, err := parseSignedReceipt(raw)
	if err != nil {
		return Receipt{}, Statement{}, err
	}
	if err := verifyReceiptSignature(sr.Version, r, pub, sig, key); err != nil {
		return Receipt{}, Statement{}, err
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

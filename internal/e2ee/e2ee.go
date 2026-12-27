package e2ee

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"

	"morse/backend/internal/chat"
	"morse/backend/internal/seal"
)

const (
	HeaderVersion    = "X-E2EE-Version"
	HeaderClientKey  = "X-Client-Pub-Key"
	HeaderModelKey   = "X-Model-Pub-Key"
	HeaderNonce      = "X-E2EE-Nonce"
	HeaderTimestamp  = "X-E2EE-Timestamp"
	HeaderLegacy     = "X-Signing-Algo"
	HeaderApplied    = "X-E2EE-Applied"
	HeaderAlgo       = "X-E2EE-Algo"
	HeaderError      = "X-E2EE-Error"
	HeaderPrompt     = "X-E2EE-Prompt"
	PromptToClient   = "client"
	Version          = "2"
	Version21        = "2.1"
	HeaderRequestKey = "X-E2EE-Request-Key"
	AlgoV21          = "x25519-aes-256-gcm-hkdf-sha256-v2.1"
	Protocol         = "phala-aci-v2"
)

const (
	nonceHexLen = 64
	gcmNonceLen = 12
	gcmTagLen   = 16
)

var RequestHeaders = [...]string{HeaderVersion, HeaderClientKey, HeaderModelKey, HeaderNonce, HeaderTimestamp}

var RequestHeaders21 = [...]string{HeaderVersion, HeaderClientKey, HeaderModelKey, HeaderNonce, HeaderTimestamp, HeaderRequestKey}

const requestKeyHexLen = 248

type Suite uint8

const (
	X25519 Suite = iota + 1
	Secp256k1
)

type suiteSpec struct {
	algo         string
	info         string
	keyLens      []int
	ephemeralLen int
}

var suites = [...]suiteSpec{
	X25519:    {"x25519-aes-256-gcm-hkdf-sha256", "aci.e2ee.v2.x25519", []int{32}, 32},
	Secp256k1: {"secp256k1-aes-256-gcm-hkdf-sha256", "aci.e2ee.v2.secp256k1", []int{64, 65}, 65},
}

func (s Suite) valid() bool { return s >= X25519 && s <= Secp256k1 }

func (s Suite) Algo() string {
	if !s.valid() {
		return ""
	}
	return suites[s].algo
}

func (s Suite) String() string { return s.Algo() }

func (s Suite) MinCiphertextHex() int {
	return 2 * (suites[s].ephemeralLen + gcmNonceLen + gcmTagLen)
}

func (s Suite) IsCiphertext(rawJSON []byte) bool {
	if len(rawJSON) < 2 || rawJSON[0] != '"' || rawJSON[len(rawJSON)-1] != '"' {
		return false
	}
	body := rawJSON[1 : len(rawJSON)-1]
	if len(body) < s.MinCiphertextHex() || len(body)%2 != 0 {
		return false
	}
	for _, c := range body {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type Params struct {
	suite          Suite
	clientKey      string
	modelKey       string
	nonce          string
	timestamp      string
	ts             int64
	promptToClient bool
	requestKey     string
}

func NewParams(client *ecdh.PrivateKey, model *ecdh.PublicKey, ts int64) (Params, error) {
	if client.Curve() != ecdh.X25519() || model.Curve() != ecdh.X25519() {
		return Params{}, errSuiteNotSealable
	}
	nonce := make([]byte, hex.DecodedLen(nonceHexLen))
	rand.Read(nonce)
	return newParams(client, model, nonce, ts), nil
}

func newParams(client *ecdh.PrivateKey, model *ecdh.PublicKey, nonce []byte, ts int64) Params {
	return Params{
		suite:     X25519,
		clientKey: hex.EncodeToString(client.PublicKey().Bytes()),
		modelKey:  hex.EncodeToString(model.Bytes()),
		nonce:     hex.EncodeToString(nonce),
		timestamp: strconv.FormatInt(ts, 10),
		ts:        ts,
	}
}

func (p Params) Suite() Suite { return p.suite }

func (p Params) Version() string {
	if p.requestKey != "" {
		return Version21
	}
	return Version
}

func (p Params) IsV21() bool { return p.requestKey != "" }

func (p Params) SealsMAC() bool { return p.IsV21() }

func (p Params) PromptToClient() bool { return p.promptToClient }

func (p Params) Timestamp() int64 { return p.ts }

// why: Phala reads the nonce's hex in either case, so two spellings of one nonce must compare equal.
func (p Params) Nonce() string { return strings.ToLower(p.nonce) }

func (p Params) ClientX25519() (*ecdh.PublicKey, error) { return p.x25519Key(p.clientKey) }

func (p Params) ModelX25519() (*ecdh.PublicKey, error) { return p.x25519Key(p.modelKey) }

func (p Params) ModelKey() []byte {
	key, _ := decodeKey(p.modelKey)
	return key
}

func (p Params) x25519Key(header string) (*ecdh.PublicKey, error) {
	if p.suite != X25519 {
		return nil, errSuiteNotSealable
	}
	key, err := decodeKey(header)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(key)
}

type Error struct {
	Type    string
	Message string
}

func (e *Error) Error() string { return "e2ee: " + e.Type + ": " + e.Message }

var (
	ErrHeaderMissing    = &Error{"e2ee_header_missing", "E2EE needs X-E2EE-Version, X-Client-Pub-Key, X-Model-Pub-Key, X-E2EE-Nonce, and X-E2EE-Timestamp."}
	ErrLegacy           = &Error{"e2ee_invalid_version", "X-Signing-Algo selects the legacy protocol. This proxy serves E2EE v2, and 2.1 where it is on."}
	ErrInvalidVersion   = &Error{"e2ee_invalid_version", "X-E2EE-Version must be 2, or 2.1 where this proxy serves it."}
	ErrInvalidHeader    = &Error{seal.RefusalInvalidHeader.Type, seal.RefusalInvalidHeader.Message}
	ErrRequestKey       = &Error{seal.RefusalRequestKey.Type, seal.RefusalRequestKey.Message}
	ErrInvalidKey       = &Error{"e2ee_invalid_public_key", "A public key is not valid hex of a supported suite's length."}
	ErrInvalidNonce     = &Error{"e2ee_invalid_nonce", "X-E2EE-Nonce must be exactly 64 hexadecimal characters."}
	ErrInvalidTimestamp = &Error{"e2ee_invalid_timestamp", "X-E2EE-Timestamp must be Unix seconds."}
	ErrStaleTimestamp   = &Error{"e2ee_stale_timestamp", "X-E2EE-Timestamp is more than 10 minutes from the proxy's clock. Seal the request again at the current time."}
	ErrNonceReused      = &Error{"e2ee_nonce_reused", "X-E2EE-Nonce was already used by an earlier request. Seal every request under a fresh nonce."}
)

var ErrNotApplied = errors.New("e2ee: upstream did not confirm E2EE with the requested version and suite")

var Scheme = &chat.Scheme{Name: Protocol, Version: Version, Headers: []string{HeaderVersion, HeaderClientKey, HeaderModelKey, HeaderNonce, HeaderTimestamp, HeaderRequestKey, HeaderLegacy, HeaderAlgo, HeaderPrompt}, Parse: parse, ErrHeaderMissing: ErrHeaderMissing, Vendor: "Phala", ProviderRule: `must carry provider as {"aci_verified":true,"zdr":true} with aci_session_ids added and nothing else`}

func parse(get func(name string) string) (chat.E2EE, bool, error) {
	params, sealed, err := ParseHeaders(get)
	return params, sealed, err
}

func ParseHeaders(get func(name string) string) (params Params, sealed bool, err error) {
	if get(HeaderLegacy) != "" {
		return Params{}, true, ErrLegacy
	}
	var values [len(RequestHeaders)]string
	present := 0
	for i, name := range RequestHeaders {
		if values[i] = get(name); values[i] != "" {
			present++
		}
	}
	requestKey := get(HeaderRequestKey)
	if present == 0 && requestKey == "" {
		return Params{}, false, nil
	}
	if present < len(RequestHeaders) {
		return Params{}, true, ErrHeaderMissing
	}
	version, clientKey, modelKey, nonce, timestamp := values[0], values[1], values[2], values[3], values[4]
	switch {
	case version == Version && requestKey != "", version == Version21 && requestKey == "":
		return Params{}, true, ErrRequestKey
	case version == Version21 && !validRequestKey(requestKey):
		return Params{}, true, ErrInvalidHeader
	case version != Version && version != Version21:
		return Params{}, true, ErrInvalidVersion
	}
	suite, ok := suiteOfKey(modelKey)
	if !ok || version == Version21 && suite != X25519 {
		return Params{}, true, ErrInvalidKey
	}
	if clientSuite, ok := suiteOfKey(clientKey); !ok || clientSuite != suite {
		return Params{}, true, ErrInvalidKey
	}
	if len(nonce) != nonceHexLen || !isHex(nonce) {
		return Params{}, true, ErrInvalidNonce
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return Params{}, true, ErrInvalidTimestamp
	}
	return Params{suite: suite, clientKey: clientKey, modelKey: modelKey, nonce: nonce, timestamp: timestamp, ts: ts, promptToClient: get(HeaderPrompt) == PromptToClient, requestKey: requestKey}, true, nil
}

func validRequestKey(value string) bool {
	if len(value) != requestKeyHexLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func CheckRequest(values func(name string) []string) error {
	switch seal.CheckE2EEHeaders(values) {
	case nil:
		return nil
	case seal.RefusalRequestKey:
		return ErrRequestKey
	}
	return ErrInvalidHeader
}

func (p Params) Forward(set func(name, value string)) {
	set(HeaderVersion, p.Version())
	set(HeaderClientKey, p.clientKey)
	set(HeaderModelKey, p.modelKey)
	set(HeaderNonce, p.nonce)
	set(HeaderTimestamp, p.timestamp)
	if p.requestKey != "" {
		set(HeaderRequestKey, p.requestKey)
	}
}

func (p Params) Confirm(get func(name string) string) error {
	if get(HeaderApplied) != "true" || get(HeaderVersion) != p.Version() || get(HeaderAlgo) != p.Algo() {
		return ErrNotApplied
	}
	return nil
}

// why: Phala lists its 2.1 key under the suite name with a -v2.1 suffix (issue #1177), so a 2.1 reply names that.
func (p Params) Algo() string {
	if p.IsV21() {
		return AlgoV21
	}
	return p.suite.Algo()
}

func (p Params) WriteApplied(set func(name, value string)) {
	set(HeaderApplied, "true")
	set(HeaderVersion, p.Version())
	set(HeaderAlgo, p.Algo())
}

func (p Params) IsCiphertext(rawJSON []byte) bool { return p.suite.IsCiphertext(rawJSON) }

func (Params) ConfirmsEncryption() bool { return true }

func (Params) SealsTools() bool { return false }

func decodeKey(value string) ([]byte, error) {
	value = strings.TrimPrefix(value, "0x")
	return hex.DecodeString(value)
}

func suiteOfKey(value string) (Suite, bool) {
	key, err := decodeKey(value)
	if err != nil {
		return 0, false
	}
	for s := X25519; s <= Secp256k1; s++ {
		if slices.Contains(suites[s].keyLens, len(key)) {
			return s, true
		}
	}
	return 0, false
}

func isHex(value string) bool {
	_, err := hex.DecodeString(value)
	return err == nil
}

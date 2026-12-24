package near

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"

	"filippo.io/edwards25519"

	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
)

const (
	HeaderSigningAlgo = "X-Signing-Algo"
	HeaderClientKey   = "X-Client-Pub-Key"
	HeaderModelKey    = "X-Model-Pub-Key"
	HeaderVersion     = "X-Encryption-Version"
	HeaderAllFields   = "X-Encrypt-All-Fields"
	Version           = "2"
	VersionV3         = "3"
	Protocol          = "near-ed25519-v2"
	ProtocolV3        = "near-ed25519-v3"
)

var RequestHeaders = [...]string{HeaderSigningAlgo, HeaderClientKey, HeaderModelKey, HeaderVersion, HeaderAllFields, HeaderKeyMode, HeaderMaxOutput}

type Params struct {
	Client ed25519.PublicKey
	Model  ed25519.PublicKey
	V3     bool
}

var (
	ErrHeaderMissing  = &e2ee.Error{Type: "e2ee_header_missing", Message: "NEAR E2EE needs X-Signing-Algo, X-Client-Pub-Key, X-Model-Pub-Key, and X-Encryption-Version, then X-Encrypt-All-Fields on version 3 or X-Key-Mode and X-Near-Max-Output-Tokens on version 4."}
	ErrInvalidAlgo    = &e2ee.Error{Type: "e2ee_invalid_algo", Message: "X-Signing-Algo must be ed25519. This proxy does not serve NEAR's ecdsa encryption."}
	ErrInvalidVersion = &e2ee.Error{Type: "e2ee_invalid_version", Message: "X-Encryption-Version must be 3 or 4. Version 2 does not bind the reply key to the request, and without the header NEAR selects version 1, so this proxy serves neither."}
	ErrPartialFields  = &e2ee.Error{Type: "e2ee_all_fields_required", Message: "X-Encrypt-All-Fields must be true or left out."}
	ErrInvalidKey     = &e2ee.Error{Type: "e2ee_invalid_public_key", Message: "X-Client-Pub-Key and X-Model-Pub-Key must each be an ed25519 public key in 64 hexadecimal characters."}
)

// PromptComment is the SSE comment line a launch chat's streamed reply opens with: the system message the proxy
// sealed and put first, which NEAR's receipt hashes with the client's own messages, so the client can rebuild the
// bytes forwarded.
func PromptComment(sealed string) []byte { return []byte(": wm-prompt " + sealed + "\n") }

// why: web, core and mobile readers match e2ee_protocol to v2's name, so it stays while e2ee_protocols lists the
// versions served.
var Scheme = &chat.Scheme{Name: Protocol, Version: Version, Protocols: []string{ProtocolV3, ProtocolV4}, Headers: RequestHeaders[:], Parse: parse, ErrHeaderMissing: ErrHeaderMissing, Vendor: "NEAR", ProviderRule: "is forwarded verbatim and may carry no provider field"}

func parse(get func(name string) string) (chat.E2EE, bool, error) {
	if get(HeaderVersion) == VersionV4 && strings.EqualFold(get(HeaderSigningAlgo), "ed25519") {
		params, err := parseV4(get)
		return params, true, err
	}
	params, sealed, err := ParseHeaders(get)
	return params, sealed, err
}

func ParseHeaders(get func(name string) string) (params Params, sealed bool, err error) {
	if get(HeaderSigningAlgo) == "" || get(HeaderVersion) == "" && get(HeaderAllFields) == "" {
		return Params{}, false, nil
	}
	if !strings.EqualFold(get(HeaderSigningAlgo), "ed25519") {
		return Params{}, true, ErrInvalidAlgo
	}
	if get(HeaderVersion) != VersionV3 {
		return Params{}, true, ErrInvalidVersion
	}
	if all := get(HeaderAllFields); all != "" && !strings.EqualFold(all, "true") {
		return Params{}, true, ErrPartialFields
	}
	if get(HeaderKeyMode) != "" {
		return Params{}, true, ErrInvalidKeyMode
	}
	if get(HeaderClientKey) == "" || get(HeaderModelKey) == "" {
		return Params{}, true, ErrHeaderMissing
	}
	client, clientOK := parseKey(get(HeaderClientKey))
	model, modelOK := parseKey(get(HeaderModelKey))
	if !clientOK || !modelOK {
		return Params{}, true, ErrInvalidKey
	}
	return Params{Client: client, Model: model, V3: true}, true, nil
}

func (p Params) version() string {
	if p.V3 {
		return VersionV3
	}
	return Version
}

func (p Params) Seal(label string, plaintext []byte) (string, error) {
	if !p.V3 {
		return seal(p.Model, plaintext, nil)
	}
	return seal(p.Model, plaintext, requestAAD(p.Client, label))
}

func (p Params) Open(recipient ed25519.PrivateKey, label, sealed string) ([]byte, error) {
	if !p.V3 {
		return open(recipient, sealed, nil)
	}
	return open(recipient, sealed, requestAAD(p.Client, label))
}

func (p Params) SealsTools() bool { return p.V3 }

func (p Params) Forward(set func(name, value string)) {
	set(HeaderSigningAlgo, "ed25519")
	set(HeaderClientKey, hex.EncodeToString(p.Client))
	set(HeaderModelKey, hex.EncodeToString(p.Model))
	set(HeaderVersion, p.version())
	set(HeaderAllFields, "true")
}

func (Params) Confirm(func(name string) string) error { return nil }

func (Params) WriteApplied(func(name, value string)) {}

func (Params) IsCiphertext(rawJSON []byte) bool { return IsCiphertext(rawJSON) }

func (Params) ConfirmsEncryption() bool { return false }

func (p Params) ModelKey() []byte { return p.Model }

func parseKey(header string) (ed25519.PublicKey, bool) {
	key, err := hex.DecodeString(header)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, false
	}
	if _, err := new(edwards25519.Point).SetBytes(key); err != nil {
		return nil, false
	}
	return key, true
}

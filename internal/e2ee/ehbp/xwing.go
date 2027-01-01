package ehbp

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
)

const (
	HeaderXWingKey       = "X-Morse-Encapsulated-Key"
	HeaderXWingHost      = "X-Morse-Host-Key"
	HeaderXWingModel     = "X-Morse-Model"
	HeaderXWingMaxOutput = "X-Morse-Max-Output-Tokens"
	XWingProtocol        = "morse-ehbp-xwing-v1"
	XWingEncLen          = 1120
	XWingPublicKeyLen    = 1216
)

// why: names of their own keep a Morse GPU host exchange from ever parsing as Tinfoil's EHBP scheme, or the other way round.
var XWingRequestHeaders = [...]string{HeaderXWingKey, HeaderXWingHost, HeaderXWingModel, HeaderXWingMaxOutput}

var (
	ErrXWingHeaderMissing = &e2ee.Error{Type: "e2ee_header_missing", Message: "Sealing to a Morse GPU host needs X-Morse-Encapsulated-Key, X-Morse-Host-Key, X-Morse-Model, and X-Morse-Max-Output-Tokens."}
	ErrInvalidXWingKey    = &e2ee.Error{Type: "e2ee_invalid_public_key", Message: "X-Morse-Encapsulated-Key must be the request's X-Wing encapsulated key in 2240 lowercase hexadecimal characters, and X-Morse-Host-Key the SHA-256 of the host's X-Wing public key in 64."}
	ErrInvalidXWingLimit  = &e2ee.Error{Type: "e2ee_output_limit_required", Message: "X-Morse-Max-Output-Tokens must be a positive integer, because the proxy can't read the sealed body's limit."}
)

var XWingScheme = &chat.Scheme{Name: XWingProtocol, Version: Version, Headers: XWingRequestHeaders[:], Parse: parseXWing, ErrHeaderMissing: ErrXWingHeaderMissing, SealsBody: true}

type XWingParams struct {
	Encapsulated [XWingEncLen]byte
	HostKey      [sha256.Size]byte
	Model        string
	Limit        int
}

var _ chat.BodySealed = XWingParams{}

func parseXWing(get func(name string) string) (chat.E2EE, bool, error) {
	given := 0
	for _, name := range XWingRequestHeaders {
		if get(name) != "" {
			given++
		}
	}
	switch given {
	case 0:
		return nil, false, nil
	case len(XWingRequestHeaders):
	default:
		return nil, true, ErrXWingHeaderMissing
	}
	enc, encOK := LowerHex(get(HeaderXWingKey), XWingEncLen)
	host, hostOK := LowerHex(get(HeaderXWingHost), sha256.Size)
	if !encOK || !hostOK {
		return nil, true, ErrInvalidXWingKey
	}
	limit, err := strconv.Atoi(get(HeaderXWingMaxOutput))
	if err != nil || limit <= 0 {
		return nil, true, ErrInvalidXWingLimit
	}
	return XWingParams{Encapsulated: [XWingEncLen]byte(enc), HostKey: [sha256.Size]byte(host), Model: get(HeaderXWingModel), Limit: limit}, true, nil
}

func (p XWingParams) Forward(set func(name, value string)) {
	set(HeaderEncapsulatedKey, hex.EncodeToString(p.Encapsulated[:]))
}

func (XWingParams) Confirm(get func(name string) string) error { return Params{}.Confirm(get) }

func (XWingParams) WriteApplied(func(name, value string)) {}

func (XWingParams) IsCiphertext([]byte) bool { return false }

func (XWingParams) ConfirmsEncryption() bool { return true }

func (XWingParams) SealsTools() bool { return false }

func (XWingParams) ModelKey() []byte { return nil }

func (p XWingParams) SealedModel() string { return p.Model }

func (p XWingParams) OutputLimit() int { return p.Limit }

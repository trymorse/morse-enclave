package near

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/strictjson"
)

const (
	HeaderKeyMode = "X-Key-Mode"
	// why: version 4 seals the output limit too, so the client names it here for the balance hold. NEAR never sees it.
	HeaderMaxOutput = "X-Near-Max-Output-Tokens"
	VersionV4       = "4"
	ProtocolV4      = "near-ed25519-v4"
	PerServer       = "ephemeral"
)

var (
	ErrInvalidKeyMode = &e2ee.Error{Type: "e2ee_invalid_version", Message: "X-Key-Mode must be ephemeral with X-Encryption-Version 4, and left out with version 3."}
	ErrInvalidLimit   = &e2ee.Error{Type: "e2ee_output_limit_required", Message: "X-Near-Max-Output-Tokens must be a positive integer equal to the sealed chat's max_tokens, because the proxy can't read the sealed one."}
	ErrNotEnveloped   = &e2ee.Error{Type: "e2ee_content_not_encrypted", Message: "With X-Encryption-Version 4 the body must hold only model, encrypted_request, and optionally stream, with the whole chat sealed in encrypted_request as lowercase hexadecimal."}
)

type PerServerParams struct {
	Client ed25519.PublicKey
	Model  ed25519.PublicKey
	Limit  int
}

var _ chat.Enveloped = PerServerParams{}

func parseV4(get func(name string) string) (chat.E2EE, error) {
	if get(HeaderClientKey) == "" || get(HeaderModelKey) == "" {
		return nil, ErrHeaderMissing
	}
	if get(HeaderKeyMode) != PerServer {
		return nil, ErrInvalidKeyMode
	}
	client, clientOK := parseKey(get(HeaderClientKey))
	model, modelOK := parseKey(get(HeaderModelKey))
	if !clientOK || !modelOK {
		return nil, ErrInvalidKey
	}
	limit, err := strconv.Atoi(get(HeaderMaxOutput))
	if err != nil || limit <= 0 {
		return nil, ErrInvalidLimit
	}
	return PerServerParams{Client: client, Model: model, Limit: limit}, nil
}

func (p PerServerParams) Forward(set func(name, value string)) {
	set(HeaderSigningAlgo, "ed25519")
	set(HeaderClientKey, hex.EncodeToString(p.Client))
	set(HeaderModelKey, hex.EncodeToString(p.Model))
	set(HeaderVersion, VersionV4)
	set(HeaderKeyMode, PerServer)
}

func (PerServerParams) Confirm(func(name string) string) error { return nil }

func (PerServerParams) WriteApplied(func(name, value string)) {}

func (PerServerParams) IsCiphertext(rawJSON []byte) bool { return IsCiphertext(rawJSON) }

func (PerServerParams) ConfirmsEncryption() bool { return false }

func (PerServerParams) SealsTools() bool { return true }

func (p PerServerParams) ModelKey() []byte { return p.Model }

func (p PerServerParams) OutputLimit() int { return p.Limit }

// why: NEAR refuses a version 4 body with any other field, and one here would be the client's text in the clear.
func (PerServerParams) Envelope(body []byte) (chat.Envelope, error) {
	var fields map[string]json.RawMessage
	if strictjson.UniqueKeys(body) != nil || json.Unmarshal(body, &fields) != nil {
		return chat.Envelope{}, ErrNotEnveloped
	}
	var e chat.Envelope
	for name, raw := range fields {
		var ok bool
		switch name {
		case "model":
			ok = json.Unmarshal(raw, &e.Model) == nil && e.Model != ""
		case "stream":
			e.Stream = string(raw) == "true"
			ok = e.Stream || string(raw) == "false"
		case "encrypted_request":
			e.SealedHex = len(raw) - len(`""`)
			ok = IsCiphertext(raw)
		}
		if !ok {
			return chat.Envelope{}, ErrNotEnveloped
		}
	}
	if e.Model == "" || e.SealedHex == 0 {
		return chat.Envelope{}, ErrNotEnveloped
	}
	return e, nil
}

type sealedFrame int

const (
	noFrame sealedFrame = iota
	wholeReply
	streamFrame
)

var replyFrames = map[string]sealedFrame{"encrypted_response": wholeReply, "encrypted_event": streamFrame, "encrypted_end": streamFrame, "encrypted_abort": streamFrame}

func (PerServerParams) SealedReply(data []byte, stream bool) bool {
	var fields map[string]json.RawMessage
	if strictjson.UniqueKeys(data) != nil || json.Unmarshal(data, &fields) != nil {
		return false
	}
	want, frames := wholeReply, 0
	if stream {
		want = streamFrame
	}
	for name, raw := range fields {
		if passes, named := namesOrCounts(name, raw); named {
			if !passes {
				return false
			}
			continue
		}
		if replyFrames[name] != want || !IsCiphertext(raw) {
			return false
		}
		frames++
	}
	return frames == 1
}

func namesOrCounts(name string, raw json.RawMessage) (passes, named bool) {
	switch name {
	case "id", "object", "model", "service_tier":
		return isName(raw), true
	case "created":
		return isCount(raw), true
	case "usage":
		return isCounts(raw), true
	}
	return false, false
}

const nameLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:"

// why: a name's length and letters are bounded, so a gateway can't pass a reply's text through one.
func isName(raw json.RawMessage) bool {
	if string(raw) == "null" {
		return true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil || len(s) > 128 {
		return false
	}
	return !strings.ContainsFunc(s, func(c rune) bool { return !strings.ContainsRune(nameLetters, c) })
}

func isCount(raw json.RawMessage) bool {
	var n uint64
	return string(raw) == "null" || json.Unmarshal(raw, &n) == nil
}

func isCounts(raw json.RawMessage) bool {
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || raw[0] != '{' {
		return isCount(raw)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	for name, value := range fields {
		if !isName(json.RawMessage(strconv.Quote(name))) || !isCounts(value) {
			return false
		}
	}
	return true
}

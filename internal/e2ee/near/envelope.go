package near

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"time"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/chacha20poly1305"
)

// why: nearai/inference-proxy docs/e2ee.md fixes these names, sizes and orders for version 4.
const (
	requestDomainV4     = "nearai-e2ee-request-v4"
	responseDomainV4    = "nearai-e2ee-response-v4"
	responseKeyDomainV4 = "nearai-e2ee-response-key-v4"
	// why: NEAR seals this path whatever path the request came by.
	sealedPath   = "/v1/chat/completions"
	frameVersion = 0x04
	chatNonceLen = 16
	saltLen      = 16
	requestBlock = 256
	replyBlock   = 64
	requestHead  = 1 + 8 + chatNonceLen + 4
	replyHead    = 4
)

type FrameKind byte

const (
	FrameJSON  FrameKind = 1
	FrameEvent FrameKind = 2
	FrameEnd   FrameKind = 3
	FrameAbort FrameKind = 4
)

var (
	errFrame     = errors.New("near: the sealed value does not hold one version 4 frame")
	errSalt      = errors.New("near: the reply changed its salt")
	errCut       = errors.New("near: the reply ended before its sealed end, or went on after it")
	errAborted   = errors.New("near: the server ended the reply early")
	errNotSealed = errors.New("near: the reply holds something that is not a sealed frame")
)

type Asked struct {
	Client ed25519.PublicKey
	Model  string
	Stream bool
}

type Exchange struct {
	Asked
	shared []byte
	nonce  [chatNonceLen]byte
	salt   []byte
	frames uint64
	ended  bool
}

func (a Asked) SealChat(server ed25519.PublicKey, chat []byte, now time.Time) (string, *Exchange, error) {
	x := &Exchange{Asked: a}
	rand.Read(x.nonce[:])
	point, err := new(edwards25519.Point).SetBytes(server)
	if err != nil {
		return "", nil, err
	}
	target, err := ecdh.X25519().NewPublicKey(point.BytesMontgomery())
	if err != nil {
		return "", nil, err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	if x.shared, err = ephemeral.ECDH(target); err != nil {
		return "", nil, err
	}
	aead, err := derived(x.shared, nil, kdfInfo)
	if err != nil {
		return "", nil, err
	}
	frame := binary.BigEndian.AppendUint64([]byte{frameVersion}, uint64(now.Unix()))
	frame = append(frame, x.nonce[:]...)
	frame = append(binary.BigEndian.AppendUint32(frame, uint32(len(chat))), chat...)
	sealed := append(ephemeral.PublicKey().Bytes(), make([]byte, nonceLen)...)
	nonce := sealed[ephemeralLen:]
	rand.Read(nonce)
	return hex.EncodeToString(aead.Seal(sealed, nonce, padded(frame, requestBlock), x.requestAAD())), x, nil
}

func (a Asked) OpenChat(server ed25519.PrivateKey, sealed string) ([]byte, time.Time, *Exchange, error) {
	x := &Exchange{Asked: a}
	raw, err := hex.DecodeString(sealed)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	if len(raw) < ephemeralLen+nonceLen+tagLen {
		return nil, time.Time{}, nil, errSealedTooShort
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(raw[:ephemeralLen])
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	digest := sha512.Sum512(server.Seed())
	private, err := ecdh.X25519().NewPrivateKey(digest[:32])
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	if x.shared, err = private.ECDH(ephemeral); err != nil {
		return nil, time.Time{}, nil, err
	}
	aead, err := derived(x.shared, nil, kdfInfo)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	frame, err := aead.Open(nil, raw[ephemeralLen:ephemeralLen+nonceLen], raw[ephemeralLen+nonceLen:], x.requestAAD())
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	if len(frame) < requestHead || frame[0] != frameVersion {
		return nil, time.Time{}, nil, errFrame
	}
	copy(x.nonce[:], frame[9:])
	chat, err := unpadded(frame, requestHead, requestBlock)
	return chat, time.Unix(int64(binary.BigEndian.Uint64(frame[1:])), 0), x, err
}

func (x *Exchange) requestAAD() []byte {
	aad := append([]byte(requestDomainV4), ed25519Suite)
	aad = append(append(aad, x.Client...), 0)
	aad = append(append(aad, sealedPath...), 0)
	aad = append(append(aad, x.Model...), 0)
	return append(aad, flag(x.Stream))
}

func (x *Exchange) replyAAD(kind FrameKind) []byte {
	aad := append([]byte(responseDomainV4), ed25519Suite)
	aad = append(append(aad, x.Client...), 0)
	aad = append(append(aad, x.nonce[:]...), 0)
	aad = append(append(aad, x.salt...), 0)
	aad = append(append(aad, sealedPath...), 0)
	aad = append(aad, flag(x.Stream), 0, byte(kind), 0)
	return append(binary.BigEndian.AppendUint64(aad, x.frames), flag(kind != FrameEvent))
}

func (x *Exchange) replyCipher() (cipher.AEAD, error) {
	info := append([]byte(responseKeyDomainV4), ed25519Suite)
	info = append(append(append(info, x.Client...), 0), x.nonce[:]...)
	return derived(x.shared, x.salt, string(info))
}

func (x *Exchange) SealFrame(kind FrameKind, plain []byte) (string, error) {
	if x.salt == nil {
		x.salt = make([]byte, saltLen)
		rand.Read(x.salt)
	}
	aead, err := x.replyCipher()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(plain))), plain...)
	sealed := aead.Seal(append(bytes.Clone(x.salt), nonce...), nonce, padded(frame, replyBlock), x.replyAAD(kind))
	x.frames++
	return hex.EncodeToString(sealed), nil
}

func (x *Exchange) OpenReply(data []byte) ([]byte, error) {
	if x.ended {
		return nil, errCut
	}
	var sealed struct {
		JSON  string `json:"encrypted_response"`
		Event string `json:"encrypted_event"`
		End   string `json:"encrypted_end"`
		Abort string `json:"encrypted_abort"`
	}
	if err := json.Unmarshal(data, &sealed); err != nil {
		return nil, err
	}
	switch {
	case sealed.JSON != "" && !x.Stream:
		x.ended = true
		return x.openFrame(FrameJSON, sealed.JSON)
	case sealed.Event != "" && x.Stream:
		return x.openFrame(FrameEvent, sealed.Event)
	case sealed.End != "" && x.Stream:
		return nil, x.openEnd(sealed.End)
	case sealed.Abort != "" && x.Stream:
		plain, err := x.openFrame(FrameAbort, sealed.Abort)
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s", errAborted, plain)
	}
	return nil, errNotSealed
}

func (x *Exchange) Ended() error {
	if !x.ended {
		return errCut
	}
	return nil
}

func (x *Exchange) openEnd(sealed string) error {
	events := x.frames
	plain, err := x.openFrame(FrameEnd, sealed)
	if err != nil {
		return err
	}
	var end struct {
		Chunks *uint64 `json:"chunk_count"`
	}
	if err := json.Unmarshal(plain, &end); err != nil || end.Chunks == nil || *end.Chunks != events {
		return errCut
	}
	x.ended = true
	return nil
}

func (x *Exchange) openFrame(kind FrameKind, sealed string) ([]byte, error) {
	raw, err := hex.DecodeString(sealed)
	if err != nil {
		return nil, err
	}
	if len(raw) < saltLen+nonceLen+tagLen {
		return nil, errSealedTooShort
	}
	if x.salt == nil {
		x.salt = bytes.Clone(raw[:saltLen])
	}
	if !bytes.Equal(x.salt, raw[:saltLen]) {
		return nil, errSalt
	}
	aead, err := x.replyCipher()
	if err != nil {
		return nil, err
	}
	frame, err := aead.Open(nil, raw[saltLen:saltLen+nonceLen], raw[saltLen+nonceLen:], x.replyAAD(kind))
	if err != nil {
		return nil, err
	}
	x.frames++
	return unpadded(frame, replyHead, replyBlock)
}

func derived(secret, salt []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, salt, info, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.NewX(key)
}

func flag(set bool) byte {
	if set {
		return 1
	}
	return 0
}

func paddedLen(n, block int) int {
	if n > 1 {
		exponent := bits.Len(uint(n)) - 1
		mask := 1<<(exponent-bits.Len(uint(exponent))) - 1
		n = (n + mask) &^ mask
	}
	return max(block, (n+block-1)/block*block)
}

func padded(frame []byte, block int) []byte {
	return append(frame, make([]byte, paddedLen(len(frame), block)-len(frame))...)
}

func unpadded(frame []byte, head, block int) ([]byte, error) {
	if len(frame) < head {
		return nil, errFrame
	}
	n := int(binary.BigEndian.Uint32(frame[head-4:]))
	if n > len(frame)-head || paddedLen(head+n, block) != len(frame) || len(bytes.Trim(frame[head+n:], "\x00")) != 0 {
		return nil, errFrame
	}
	return frame[head : head+n], nil
}

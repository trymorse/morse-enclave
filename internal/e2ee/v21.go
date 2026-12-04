package e2ee

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"morse/backend/internal/jcs"
	"morse/backend/internal/strictjson"
)

const (
	requestPurpose21  = "aci.e2ee.request.v2.1"
	responsePurpose21 = "aci.e2ee.response.v2.1"
	requestKeyPurpose = "aci.e2ee.request-key.v2.1"
	fieldInfo21       = "aci.e2ee.v2.1.x25519"
	requestKeyInfo    = "aci.e2ee.v2.1.x25519.request-key"
	macInfo           = "aci.e2ee.v2.1.response-mac"
	requestSecretLen  = 32
	macMember         = "e2ee_mac"
	x25519KeyLen      = 32
)

var errMAC = errors.New("e2ee: a reply object does not carry its own e2ee_mac")

// why: E2EE 2.1 draws a request secret, nonce and request key for one request, so every attempt needs a new V21
// (Phala private-ai-gateway spec/e2ee-v2.md §10).
type V21 struct {
	Params
	random  io.Reader
	client  *ecdh.PrivateKey
	service *ecdh.PublicKey
	model   string
	secret  []byte
}

func NewV21(random io.Reader, client *ecdh.PrivateKey, service *ecdh.PublicKey, model string, ts int64) (*V21, error) {
	if client.Curve() != ecdh.X25519() || service.Curve() != ecdh.X25519() {
		return nil, errSuiteNotSealable
	}
	drawn := make([]byte, hex.DecodedLen(nonceHexLen)+requestSecretLen)
	if _, err := io.ReadFull(random, drawn); err != nil {
		return nil, err
	}
	nonce, secret := drawn[:hex.DecodedLen(nonceHexLen)], drawn[hex.DecodedLen(nonceHexLen):]
	return &V21{Params: newParams(client, service, nonce, ts), random: random, client: client, service: service, model: model, secret: secret}, nil
}

// why: a 2.1 content plaintext is its JSON encoding, so text shaped like a content array stays text (spec/e2ee-v2.md §10.5).
func (v *V21) SealContent(message int, plaintext string) (string, error) {
	return v.seal(v.aad(requestPurpose21, map[string]any{"field": "messages." + strconv.Itoa(message) + ".content"}), v.secret, fieldInfo21, jcs.String(plaintext))
}

func (v *V21) BindBody(body []byte) error {
	canonical, err := jcs.CanonicalizeRFC8785(body)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	aad := v.aad(requestKeyPurpose, map[string]any{"client_pub_key": v.clientKey})
	v.requestKey, err = v.seal(aad, nil, requestKeyInfo, append(append([]byte(nil), v.secret...), digest[:]...))
	return err
}

func (v *V21) Open(replyID string, f ResponseField, sealed string) ([]byte, error) {
	return open(v.client, v.aad(responsePurpose21, map[string]any{"id": replyID, "field": f.String()}), v.secret, fieldInfo21, sealed)
}

func (v *V21) CheckMAC(object []byte) error {
	// why: a repeated key leaves it open which value the MAC covers and which a reader takes.
	if err := strictjson.UniqueKeys(object); err != nil {
		return fmt.Errorf("%w: %w", errMAC, err)
	}
	decoded, err := jcs.DecodeIJSON(object)
	if err != nil {
		return fmt.Errorf("%w: %w", errMAC, err)
	}
	members, ok := decoded.(map[string]any)
	if !ok {
		return errMAC
	}
	sent, _ := members[macMember].(string)
	delete(members, macMember)
	canonical, err := jcs.MarshalRFC8785(members)
	if err != nil {
		return fmt.Errorf("%w: %w", errMAC, err)
	}
	key, err := hkdf.Key(sha256.New, v.secret, nil, macInfo, sha256.Size)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	if !hmac.Equal([]byte(sent), []byte(hex.EncodeToString(mac.Sum(nil)))) {
		return errMAC
	}
	return nil
}

func (v *V21) aad(purpose string, named map[string]any) []byte {
	named["algo"] = AlgoV21
	named["model"] = v.model
	named["nonce"] = v.nonce
	named["purpose"] = purpose
	named["ts"] = json.Number(v.timestamp)
	// why: every member is a string or the timestamp NewV21 formatted, which canonicalization cannot refuse.
	canonical, err := jcs.Marshal(named)
	if err != nil {
		panic(err)
	}
	return canonical
}

func (v *V21) seal(aad, salt []byte, info string, plaintext []byte) (string, error) {
	drawn := make([]byte, x25519KeyLen+gcmNonceLen)
	if _, err := io.ReadFull(v.random, drawn); err != nil {
		return "", err
	}
	ephemeral, err := ecdh.X25519().NewPrivateKey(drawn[:x25519KeyLen])
	if err != nil {
		return "", err
	}
	gcm, err := fieldCipher(ephemeral, v.service, salt, info)
	if err != nil {
		return "", err
	}
	nonce := drawn[x25519KeyLen:]
	sealed := append(ephemeral.PublicKey().Bytes(), nonce...)
	return hex.EncodeToString(gcm.Seal(sealed, nonce, plaintext, aad)), nil
}

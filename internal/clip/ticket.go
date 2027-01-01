package clip

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"
)

const (
	UploadPath    = "/v1/vendor-upload/"
	UploadPattern = "PUT " + UploadPath + "{ticket}"
	RefPath       = "/v1/vendor-ref/"
	RefPattern    = "GET " + RefPath + "{ticket}"

	EpochSize = 8

	ticketVersion    = 1
	refTicketVersion = 2
	ticketHead       = 1 + EpochSize
	maxTicket        = 4 << 10
	infoTicketKey    = "morse-clip-ticket-v1"
)

var (
	ErrTicket      = errors.New("clip: not an upload ticket")
	ErrSealTicket  = errors.New("clip: not a seal ticket")
	ErrRefTicket   = errors.New("clip: not a reference ticket")
	ErrTicketEpoch = errors.New("clip: the upload ticket is sealed under another fleet key")
)

type Ticket struct {
	Key      Key
	Clip     string
	Store    string
	Deadline time.Time
}

// why: the relay keeps a seal ticket while the vendor works, so the public upload address must refuse one: a clip put
// there would stand in for the vendor's.
type SealTicket struct {
	Upload   Ticket
	VendorID string
}

type ticketWire struct {
	Key      []byte `json:"k"`
	Clip     string `json:"c"`
	Store    string `json:"s"`
	Deadline int64  `json:"d"`
}

type sealTicketWire struct {
	ticketWire
	VendorID string `json:"v"`
}

type RefTicket struct {
	Key       Key
	Ref       string
	Store     string
	MediaType string
	Deadline  time.Time
}

type refTicketWire struct {
	Key       []byte `json:"k"`
	Ref       string `json:"r"`
	Store     string `json:"s"`
	MediaType string `json:"m"`
	Deadline  int64  `json:"d"`
}

type TicketKey struct {
	aead  cipher.AEAD
	epoch [EpochSize]byte
}

type TicketKeys func() (*TicketKey, bool)

// why: the fleet secret is the enclaves' task key (internal/taskseal), which only an attested enclave of this image
// takes from a peer, so one HKDF label apart from the task bundles' gives every instance the same ticket key.
func NewTicketKey(fleet [KeySize]byte, epoch [EpochSize]byte) (*TicketKey, error) {
	sub, err := hkdf.Key(sha256.New, fleet[:], nil, infoTicketKey, KeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(sub)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &TicketKey{aead: aead, epoch: epoch}, nil
}

func sealTicketBytes(k *TicketKey, version byte, plain []byte) string {
	head := append([]byte{version}, k.epoch[:]...)
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	sealed := k.aead.Seal(append(head, nonce...), nonce, plain, head)
	return base64.RawURLEncoding.EncodeToString(sealed)
}

func openTicketBytes(k *TicketKey, version byte, s string, errInvalid error) ([]byte, error) {
	if len(s) > maxTicket {
		return nil, errInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) < ticketHead+nonceSize+TagSize || raw[0] != version {
		return nil, errInvalid
	}
	if [EpochSize]byte(raw[1:ticketHead]) != k.epoch {
		return nil, ErrTicketEpoch
	}
	plain, err := k.aead.Open(nil, raw[ticketHead:ticketHead+nonceSize], raw[ticketHead+nonceSize:], raw[:ticketHead])
	if err != nil {
		return nil, errInvalid
	}
	return plain, nil
}

func (t Ticket) Seal(k *TicketKey) string {
	plain, _ := json.Marshal(t.wire())
	return sealTicketBytes(k, ticketVersion, plain)
}

func (t Ticket) wire() ticketWire {
	return ticketWire{Key: t.Key[:], Clip: t.Clip, Store: t.Store, Deadline: t.Deadline.Unix()}
}

func (t SealTicket) Seal(k *TicketKey) string {
	plain, _ := json.Marshal(sealTicketWire{ticketWire: t.Upload.wire(), VendorID: t.VendorID})
	return sealTicketBytes(k, ticketVersion, plain)
}

func (t Ticket) URL(origin Origin, k *TicketKey) string {
	return origin.String() + UploadPath + t.Seal(k)
}

func ParseTicket(k *TicketKey, s string) (Ticket, error) {
	plain, err := openTicketBytes(k, ticketVersion, s, ErrTicket)
	if err != nil {
		return Ticket{}, err
	}
	var w ticketWire
	if !decodeTicket(plain, &w) {
		return Ticket{}, ErrTicket
	}
	t, whole := w.ticket()
	if !whole {
		return Ticket{}, ErrTicket
	}
	return t, nil
}

func ParseSealTicket(k *TicketKey, s string) (SealTicket, error) {
	plain, err := openTicketBytes(k, ticketVersion, s, ErrSealTicket)
	if err != nil {
		return SealTicket{}, err
	}
	var w sealTicketWire
	if !decodeTicket(plain, &w) || w.VendorID == "" {
		return SealTicket{}, ErrSealTicket
	}
	t, whole := w.ticket()
	if !whole {
		return SealTicket{}, ErrSealTicket
	}
	return SealTicket{Upload: t, VendorID: w.VendorID}, nil
}

func decodeTicket(plain []byte, into any) bool {
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	return dec.Decode(into) == nil && !dec.More()
}

func (w ticketWire) ticket() (Ticket, bool) {
	if len(w.Key) != KeySize || w.Clip == "" || w.Store == "" || w.Deadline <= 0 {
		return Ticket{}, false
	}
	return Ticket{Key: Key(w.Key), Clip: w.Clip, Store: w.Store, Deadline: time.Unix(w.Deadline, 0)}, true
}

func allowedRefMediaType(s string) bool {
	switch s {
	case "image/png", "image/jpeg", "image/webp":
		return true
	default:
		return false
	}
}

func (t RefTicket) URL(origin Origin, k *TicketKey) string {
	plain, _ := json.Marshal(refTicketWire{Key: t.Key[:], Ref: t.Ref, Store: t.Store, MediaType: t.MediaType, Deadline: t.Deadline.Unix()})
	return origin.String() + RefPath + sealTicketBytes(k, refTicketVersion, plain)
}

func ParseRefTicket(k *TicketKey, s string) (RefTicket, error) {
	plain, err := openTicketBytes(k, refTicketVersion, s, ErrRefTicket)
	if err != nil {
		return RefTicket{}, err
	}
	var w refTicketWire
	if !decodeTicket(plain, &w) || len(w.Key) != KeySize || w.Ref == "" || w.Store == "" || !allowedRefMediaType(w.MediaType) || w.Deadline <= 0 {
		return RefTicket{}, ErrRefTicket
	}
	return RefTicket{Key: Key(w.Key), Ref: w.Ref, Store: w.Store, MediaType: w.MediaType, Deadline: time.Unix(w.Deadline, 0)}, nil
}

type Origin struct{ u *url.URL }

func ParseOrigin(name, raw string) (Origin, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.TrimRight(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return Origin{}, fmt.Errorf("%s must be the https origin the vendor uploads each clip to, with no path, such as https://inference.trymorse.ai", name)
	}
	return Origin{u: &url.URL{Scheme: u.Scheme, Host: u.Host}}, nil
}

func (o Origin) String() string { return o.u.String() }

type Store struct{ u *url.URL }

func ParseStore(name, raw string) (Store, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return Store{}, fmt.Errorf("%s must be the https URL of the bucket that holds sealed clips, as VIDEO_STORE_URL names it, such as https://account.r2.cloudflarestorage.com/bucket", name)
	}
	return Store{u: &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/")}}, nil
}

func (s Store) Holds(dest string) bool {
	u, err := url.Parse(dest)
	return err == nil && s.u != nil && u.Scheme == s.u.Scheme && u.Host == s.u.Host && u.User == nil && u.Fragment == "" &&
		strings.HasPrefix(u.Path, s.u.Path+"/") && len(u.Path) > len(s.u.Path)+1 && path.Clean(u.Path) == u.Path
}

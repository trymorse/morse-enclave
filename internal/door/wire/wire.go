package wire

import (
	"encoding/json"
	"slices"
	"time"

	"morse/backend/internal/seal"
	"morse/backend/internal/sigstore/tuf"
	"morse/backend/internal/taskseal"
)

const (
	RecordType = "morse-door-boot-v1"

	PinsMaxAge    = 7 * 24 * time.Hour
	MaxKeyAge     = 60 * 24 * time.Hour
	KeyAgeMargin  = 24 * time.Hour
	MaxTaskKeyAge = 30 * 24 * time.Hour

	StateUnserved   = "unserved"
	StateServing    = "serving"
	StateUnrecorded = "unrecorded"

	TaskKeysPending = "pending"
	TaskKeysSettled = "settled"
	TaskKeysTaken   = "taken"
	TaskKeysOwn     = "own"
)

var hosts = map[string][]string{
	"prod": {"inference.trymorse.ai", "api.morseinference.com"},
	"dev":  {"inference.watermark.ac"},
}

func Hosts(environment string) []string { return slices.Clone(hosts[environment]) }

type Logged struct {
	Log   string `json:"log"`
	Index uint64 `json:"index"`
}

type Entry struct {
	Certificate []byte `json:"certificate"`
	Digest      []byte `json:"digest"`
	Signature   []byte `json:"signature"`
}

type Proof struct {
	Entry json.RawMessage `json:"entry"`
	TUF   tuf.Set         `json:"tuf"`
}

type Answer struct {
	Object            string             `json:"object"`
	State             string             `json:"state"`
	Environment       string             `json:"environment"`
	SPKISHA256        string             `json:"spki_sha256"`
	Names             []string           `json:"names"`
	CSR               string             `json:"csr,omitempty"`
	Origin            AnswerOrigin       `json:"origin"`
	RecordCertificate []byte             `json:"record"`
	TUFRoot           int64              `json:"tuf_root_version"`
	Receipt           *Logged            `json:"receipt"`
	Records           []Logged           `json:"records"`
	Certificate       *AnswerCertificate `json:"certificate,omitempty"`
	Document          []byte             `json:"document"`
	TaskKeys          *TaskKeysAnswer    `json:"task_keys,omitempty"`
	XWingPublicKey    []byte             `json:"xwing_public_key,omitempty"`
}

type AnswerOrigin struct {
	Born  time.Time   `json:"born"`
	From  *seal.KeyID `json:"from"`
	Floor uint64      `json:"floor"`
}

type AnswerCertificate struct {
	Issuer    string    `json:"issuer"`
	Serial    string    `json:"serial"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

type Refusal struct {
	Status  int    `json:"-"`
	Object  string `json:"object"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

type Pins struct {
	Statement []byte `json:"statement"`
	Bundle    []byte `json:"bundle"`
}

type Handoff struct {
	Receiver      []byte `json:"receiver"`
	ReceiverXWing []byte `json:"receiver_xwing,omitempty"`
	Pins          Pins   `json:"pins"`
}

type Handed struct {
	Blob     []byte `json:"blob"`
	Document []byte `json:"document"`
	Pins     Pins   `json:"pins"`
}

type HandedKey struct {
	Label       string
	PeerPath    string
	HandoffPath string
	Path        string
	Payload     string
}

var (
	DoorKey = HandedKey{Label: "door", PeerPath: "/handoff", HandoffPath: "/door/handoff", Path: "/door/key", Payload: "morse-door-key-v1"}
	TaskKey = HandedKey{Label: "task keys", PeerPath: "/task-keys/handoff", HandoffPath: "/task-keys/handoff", Path: "/task-keys", Payload: "morse-task-keys-v1"}
)

type TaskKeysAnswer struct {
	Object string                `json:"object"`
	State  string                `json:"state"`
	Epoch  *taskseal.Epoch       `json:"epoch,omitempty"`
	Source string                `json:"source,omitempty"`
	Why    taskseal.SettleReason `json:"why,omitempty"`
}

type TaskKeysSettle struct {
	Why taskseal.SettleReason `json:"why"`
}

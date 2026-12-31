package attestation

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync/atomic"

	"morse/backend/internal/strictjson"
)

//go:embed morse_hosts_pins.json
var embeddedMorseHostsPins []byte

const (
	morsePinsUntagged = 2
	morsePinsTagged   = 3
)

type morsePinsDocument struct {
	SchemaVersion int               `json:"schema_version"`
	TestValues    bool              `json:"test_values,omitempty"`
	MinGPUs       int               `json:"min_gpus"`
	Images        []json.RawMessage `json:"images"`
	LaunchFiles   []MorseLaunchPin  `json:"launch_files"`
	BootDigests   []string          `json:"boot_digests"`
	ModelDigests  []string          `json:"model_digests"`
}

type taggedMorseBootPin struct {
	Platform string `json:"platform"`
	MorseBootPin
}

type taggedMorseSNPPin struct {
	Platform string `json:"platform"`
	MorseSNPPin
}

type MorseHostsSet struct {
	Pins   MorsePins
	Source VendorSource
}

var activeMorsePins atomic.Pointer[MorseHostsSet]

func init() {
	pins, err := ParseMorsePinsJSON(embeddedMorseHostsPins)
	if err != nil {
		panic(fmt.Sprintf("attestation: embedded morse_hosts_pins.json is invalid: %v", err))
	}
	activeMorsePins.Store(&MorseHostsSet{Pins: pins})
}

func ActiveMorsePins() MorseHostsSet {
	return *activeMorsePins.Load()
}

func SwapMorsePins(next MorseHostsSet) {
	activeMorsePins.Store(&next)
}

func ParseMorsePinsJSON(raw []byte) (MorsePins, error) {
	if err := strictjson.UniqueKeys(raw); err != nil {
		return MorsePins{}, fmt.Errorf("morse pins: %w", err)
	}
	var doc morsePinsDocument
	if err := decodeStrict(raw, &doc); err != nil {
		return MorsePins{}, fmt.Errorf("morse pins: %w", err)
	}
	if doc.MinGPUs < 1 {
		return MorsePins{}, errors.New("morse pins: min_gpus must be at least 1")
	}
	images, err := parseMorseImagePins(doc.SchemaVersion, doc.Images)
	if err != nil {
		return MorsePins{}, fmt.Errorf("morse pins: %w", err)
	}
	if err := checkLaunchPins(doc.LaunchFiles); err != nil {
		return MorsePins{}, err
	}
	bootDigests, err := parseSHA256List("boot_digests", doc.BootDigests)
	if err != nil {
		return MorsePins{}, err
	}
	modelDigests, err := parseSHA256List("model_digests", doc.ModelDigests)
	if err != nil {
		return MorsePins{}, err
	}
	return MorsePins{
		HostKind:     PinnedConfOSHosts{LaunchFiles: slices.Clone(doc.LaunchFiles)},
		Images:       images,
		BootDigests:  bootDigests,
		ModelDigests: modelDigests,
		MinGPUs:      doc.MinGPUs,
	}, nil
}

func decodeStrict(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func parseMorseImagePins(schema int, raws []json.RawMessage) ([]MorseImagePin, error) {
	if schema != morsePinsUntagged && schema != morsePinsTagged {
		return nil, fmt.Errorf("unsupported schema_version %d", schema)
	}
	if len(raws) == 0 {
		return nil, errors.New("images must not be empty")
	}
	images := make([]MorseImagePin, 0, len(raws))
	for i, raw := range raws {
		image, err := parseMorseImagePin(schema, raw)
		if err != nil {
			return nil, fmt.Errorf("images[%d]: %w", i, err)
		}
		if !image.complete() {
			return nil, fmt.Errorf("image %q is incomplete", image.ImageName())
		}
		images = append(images, image)
	}
	return images, nil
}

func parseMorseImagePin(schema int, raw json.RawMessage) (MorseImagePin, error) {
	if schema == morsePinsUntagged {
		var pin MorseBootPin
		err := decodeStrict(raw, &pin)
		return pin, err
	}
	var tag struct {
		Platform string `json:"platform"`
	}
	if err := json.Unmarshal(raw, &tag); err != nil {
		return nil, err
	}
	switch tag.Platform {
	case "tdx":
		var pin taggedMorseBootPin
		err := decodeStrict(raw, &pin)
		return pin.MorseBootPin, err
	case "snp":
		var pin taggedMorseSNPPin
		err := decodeStrict(raw, &pin)
		return pin.MorseSNPPin, err
	default:
		return nil, fmt.Errorf("platform %q is neither tdx nor snp", tag.Platform)
	}
}

func checkLaunchPins(pins []MorseLaunchPin) error {
	if len(pins) == 0 {
		return errors.New("morse pins: launch_files must not be empty")
	}
	for _, pin := range pins {
		if pin.Name == "" {
			return errors.New("morse pins: a launch file has no name")
		}
		if err := CheckConfOSLaunchFile([]byte(pin.Content)); err != nil {
			return fmt.Errorf("morse pins: launch file %q: %w", pin.Name, err)
		}
	}
	return nil
}

func parseSHA256List(field string, items []string) ([][sha256.Size]byte, error) {
	if len(items) == 0 {
		return nil, fmt.Errorf("morse pins: %s must not be empty", field)
	}
	out := make([][sha256.Size]byte, 0, len(items))
	for _, raw := range items {
		if len(raw) != sha256.Size*2 {
			return nil, fmt.Errorf("morse pins: %s entry %q is not 64 hex chars", field, raw)
		}
		var sum [sha256.Size]byte
		if _, err := hex.Decode(sum[:], []byte(raw)); err != nil {
			return nil, fmt.Errorf("morse pins: %s entry %q: %w", field, raw, err)
		}
		if sum == ([sha256.Size]byte{}) {
			return nil, fmt.Errorf("morse pins: %s contains all-zero digest", field)
		}
		out = append(out, sum)
	}
	return out, nil
}

func (p MorsePins) Lists(field, value string) bool {
	switch field {
	case "images":
		return slices.ContainsFunc(p.Images, func(i MorseImagePin) bool { return i.ImageName() == value })
	case "boot_digests":
		return containsHexDigest(p.BootDigests, value)
	case "model_digests":
		return containsHexDigest(p.ModelDigests, value)
	default:
		return false
	}
}

func containsHexDigest(digests [][sha256.Size]byte, want string) bool {
	for _, d := range digests {
		if hex.EncodeToString(d[:]) == want {
			return true
		}
	}
	return false
}

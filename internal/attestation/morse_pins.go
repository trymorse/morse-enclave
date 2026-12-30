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

type MorsePinsDocument struct {
	SchemaVersion int              `json:"schema_version"`
	TestValues    bool             `json:"test_values,omitempty"`
	MinGPUs       int              `json:"min_gpus"`
	Images        []MorseBootPin   `json:"images"`
	LaunchFiles   []MorseLaunchPin `json:"launch_files"`
	BootDigests   []string         `json:"boot_digests"`
	ModelDigests  []string         `json:"model_digests"`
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
	var doc MorsePinsDocument
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return MorsePins{}, fmt.Errorf("morse pins: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return MorsePins{}, errors.New("morse pins: trailing data after JSON object")
	}
	if doc.SchemaVersion != 2 {
		return MorsePins{}, fmt.Errorf("morse pins: unsupported schema_version %d", doc.SchemaVersion)
	}
	if doc.MinGPUs < 1 {
		return MorsePins{}, errors.New("morse pins: min_gpus must be at least 1")
	}
	if len(doc.Images) == 0 {
		return MorsePins{}, errors.New("morse pins: images must not be empty")
	}
	for _, img := range doc.Images {
		if !img.complete() {
			return MorsePins{}, fmt.Errorf("morse pins: image %q has incomplete boot registers", img.Name)
		}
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
		Images:       slices.Clone(doc.Images),
		BootDigests:  bootDigests,
		ModelDigests: modelDigests,
		MinGPUs:      doc.MinGPUs,
	}, nil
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
		return slices.ContainsFunc(p.Images, func(i MorseBootPin) bool { return i.Name == value })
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

package attestation

import (
	_ "embed"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
)

//go:embed phala_pins.json
var phalaPinsJSON []byte

//go:embed near_pins.json
var nearPinsJSON []byte

//go:embed tinfoil_pins.json
var tinfoilPinsJSON []byte

//go:embed tinfoil_tdx_pins.json
var tinfoilTDXPinsJSON []byte

var tdxPins = sync.OnceValue(func() TDXPins {
	pins, err := ParseTinfoilTDXPins(tinfoilTDXPinsJSON)
	if err != nil {
		panic("attestation: embedded tinfoil_tdx_pins.json: " + err.Error())
	}
	return pins
})

func TinfoilTDXPins() TDXPins { return tdxPins() }

// The Privacy Veil's filter runs in a Tinfoil enclave of its own, pinned as the router is. Its pins are not in a
// VendorSet: the pins repository does not carry them yet, so a signed release never swaps them, and a new filter
// release takes a code release.
//
//go:embed tinfoil_pii_pins.json
var tinfoilFilterPinsJSON []byte

var filterPins = sync.OnceValue(func() RouterPins {
	pins, err := ParseTinfoilPins(tinfoilFilterPinsJSON)
	if err != nil {
		panic("attestation: embedded tinfoil_pii_pins.json: " + err.Error())
	}
	return pins
})

// VendorSource says where a VendorSet came from: the files compiled into the binary, or a signed release of
// the pins repository, which StatementSHA256 names by the hash of its vendor statement.
type VendorSource struct {
	Sequence        uint64
	StatementSHA256 string
}

// Embedded is the source of the boot set.
func (s VendorSource) Embedded() bool { return s.StatementSHA256 == "" }

func (s VendorSource) String() string {
	if s.Embedded() {
		return "embedded"
	}
	return fmt.Sprintf("sequence %d, statement sha256 %s", s.Sequence, s.StatementSHA256)
}

// why: a signed v7 release replaces every vendor pin at once, including Phala's boot-register-pinned model server
// images; v6 and v5 releases keep the boot-register image list already in force.
type VendorSet struct {
	Phala             IdentityPins
	PhalaKMSRoot      string
	Near              GatewayModelPins
	Tinfoil           RouterPins
	PhalaServerImages []OSImage
	Source            VendorSource
}

// VendorCounts is how many pins a set holds, so a log can say what a swap would add or drop.
type VendorCounts struct {
	PhalaReleases   int
	PhalaImages     int
	ServerImages    int
	NearComposes    int
	NearImages      int
	TinfoilReleases int
}

func (s VendorSet) Counts() VendorCounts {
	return VendorCounts{
		PhalaReleases:   len(s.Phala.Releases),
		PhalaImages:     len(s.Phala.Images),
		ServerImages:    len(s.PhalaServerImages),
		NearComposes:    len(s.Near.Gateway.Composes) + len(s.Near.Model.Composes),
		NearImages:      len(s.Near.Gateway.Images) + len(s.Near.Model.Images),
		TinfoilReleases: len(s.Tinfoil.Releases),
	}
}

type VendorFiles struct {
	Phala, Near, Tinfoil, ServerImages []byte
}

func ParseVendorSet(files VendorFiles, source VendorSource) (VendorSet, error) {
	set, err := parseVendorPins(files.Phala, files.Near, files.Tinfoil, source)
	if err != nil {
		return VendorSet{}, err
	}
	if set.PhalaServerImages, err = ParsePhalaServerImages(files.ServerImages); err != nil {
		return VendorSet{}, fmt.Errorf("phala_server_images.json: %w", err)
	}
	return set, nil
}

// why: v5 statements digest no image list and v6 statements carry only hash-only entries without hardware boot
// registers, so both keep the boot-register-pinned list of kept and leave files.ServerImages unread.
func ParseVendorSetKeepingImages(files VendorFiles, source VendorSource, kept VendorSet) (VendorSet, error) {
	set, err := parseVendorPins(files.Phala, files.Near, files.Tinfoil, source)
	if err != nil {
		return VendorSet{}, err
	}
	set.PhalaServerImages = slices.Clone(kept.PhalaServerImages)
	return set, nil
}

func parseVendorPins(phala, near, tinfoil []byte, source VendorSource) (VendorSet, error) {
	set := VendorSet{Source: source}
	v5, err := ParsePhalaPinsV5(phala)
	if err != nil {
		return VendorSet{}, fmt.Errorf("phala_pins.json: %w", err)
	}
	set.Phala, set.PhalaKMSRoot = v5.IdentityPins, v5.KMSRoot
	if set.Near, err = ParseNearPins(near); err != nil {
		return VendorSet{}, fmt.Errorf("near_pins.json: %w", err)
	}
	if set.Tinfoil, err = ParseTinfoilPins(tinfoil); err != nil {
		return VendorSet{}, fmt.Errorf("tinfoil_pins.json: %w", err)
	}
	return set, nil
}

var embedded = sync.OnceValue(func() *VendorSet {
	set, err := ParseVendorSet(VendorFiles{Phala: phalaPinsJSON, Near: nearPinsJSON, Tinfoil: tinfoilPinsJSON, ServerImages: phalaServerImagesJSON}, VendorSource{})
	if err != nil {
		panic("attestation: embedded pins: " + err.Error())
	}
	return &set
})

// active is the set callers judge by. It is nil until a swap, which leaves the embedded set in force.
var active atomic.Pointer[VendorSet]

func Vendors() VendorSet {
	if set := active.Load(); set != nil {
		return *set
	}
	return *embedded()
}

func SwapVendors(set VendorSet) VendorSet {
	prev := Vendors()
	active.Store(&set)
	return prev
}

func PhalaPins() IdentityPins { return Vendors().Phala }

func NearPins() GatewayModelPins { return Vendors().Near }

func TinfoilPins() RouterPins { return Vendors().Tinfoil }

func PhalaServerImages() []OSImage { return slices.Clone(Vendors().PhalaServerImages) }

// TinfoilFilterPins are the pins of the Privacy Veil's filter.
func TinfoilFilterPins() RouterPins { return filterPins() }

func LoadPhalaPins(path string) (IdentityPins, error) {
	if path == "" {
		return PhalaPins(), nil
	}
	p, err := LoadPhalaPinsV5(path)
	return p.IdentityPins, err
}

func LoadNearPins(path string) (GatewayModelPins, error) {
	if path == "" {
		return NearPins(), nil
	}
	return readPins(path, ParseNearPins)
}

func LoadTinfoilPins(path string) (RouterPins, error) {
	if path == "" {
		return TinfoilPins(), nil
	}
	return readPins(path, ParseTinfoilPins)
}

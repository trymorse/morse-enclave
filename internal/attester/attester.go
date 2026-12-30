package attester

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"morse/backend/internal/baseurl"
)

type Upstream struct {
	BaseURL string
	Host    string
	Model   string
	APIKey  string
}

type Vendor struct {
	Name        string
	Gateway     string
	KeyEnv      string
	retriesBusy bool
	transcribes bool
	sealsBody   bool
	sealsTools  bool
	sealsAudio  bool
}

var Phala = &Vendor{Name: "phala", Gateway: "https://inference.phala.com", KeyEnv: "PHALA_API_KEY"}

var Near = &Vendor{Name: "near", Gateway: "https://cloud-api.near.ai", KeyEnv: "NEAR_API_KEY", transcribes: true, sealsTools: true}

// why: Tinfoil's router seals whole request and reply bodies (EHBP), so a sealed chat carries native tool calls.
var Tinfoil = &Vendor{Name: "tinfoil", Gateway: "https://inference.tinfoil.sh", KeyEnv: "TINFOIL_API_KEY", retriesBusy: true, sealsBody: true, sealsAudio: true}

// why: Morse's attested GPU hosts speak X-Wing EHBP behind one attester; the live host pool lives behind it.
var Morse = &Vendor{Name: "morse", Gateway: "https://morse-tee.internal", KeyEnv: "MORSE_TEE_API_KEY", retriesBusy: true, sealsBody: true}

var vendors = []*Vendor{Phala, Near, Tinfoil, Morse}

var ErrUnknown = errors.New("unknown attester")

func Vendors() []*Vendor { return slices.Clone(vendors) }

func Parse(name string) (*Vendor, error) {
	if i := slices.IndexFunc(vendors, func(v *Vendor) bool { return v.Name == name }); i >= 0 {
		return vendors[i], nil
	}
	return nil, fmt.Errorf("%w %q: must be one of %v", ErrUnknown, name, vendors)
}

func (v *Vendor) String() string { return v.Name }

func (v *Vendor) RetriesBusy() bool { return v.retriesBusy }

// SealsBody is whether a client seals the whole request body to the gateway's key, rather than each message's
// content, so the request can carry tools.
func (v *Vendor) SealsBody() bool { return v.sealsBody }

func (v *Vendor) SealsTools() bool { return v.sealsTools }

// Transcribes is whether the gateway serves an attested transcription model, which it reads in the clear.
func (v *Vendor) Transcribes() bool { return v.transcribes }

func (v *Vendor) SealsAudio() bool { return v.sealsAudio }

func (v *Vendor) At(gateway string) (Upstream, error) {
	gateway = cmp.Or(gateway, v.Gateway)
	u, err := baseurl.Parse("gateway", v.Gateway, gateway)
	if err != nil {
		return Upstream{}, err
	}
	return Upstream{BaseURL: strings.TrimRight(gateway, "/"), Host: u.Hostname()}, nil
}

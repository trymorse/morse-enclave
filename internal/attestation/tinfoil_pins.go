package attestation

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"morse/backend/internal/aci"
)

// RouterPins name what may serve Tinfoil's routes: the router hosts, each router release by the
// measurement its Sigstore provenance publishes (checked with gh attestation verify before it is
// pinned), and the platform a release must boot on.
type RouterPins struct {
	Hosts    []string        `json:"hosts"`
	Releases []RouterRelease `json:"releases"`
	Policy   string          `json:"policy"`
	VMPL     uint32          `json:"vmpl"`
	MinTCB   SNPTCB          `json:"min_tcb"`
	// why: TDX pinning lives in a separate file (tinfoil_tdx_pins.json), never as new keys in tinfoil_pins.json.
	TDX *TDXPins `json:"-"`
}

type TDXPins struct {
	Releases []TDXRelease `json:"releases"`
}

type TDXRelease struct {
	Name  string `json:"name"`
	RTMR1 string `json:"rtmr1"`
	RTMR2 string `json:"rtmr2"`
}

func ParseTinfoilTDXPins(raw []byte) (TDXPins, error) {
	var p TDXPins
	if err := decodePins(raw, &p); err != nil {
		return TDXPins{}, err
	}
	if err := p.check(); err != nil {
		return TDXPins{}, fmt.Errorf("%w: %w", ErrPins, err)
	}
	return p, nil
}

func (p TDXPins) check() error {
	for i, r := range p.Releases {
		if r.Name == "" {
			return fmt.Errorf("every %s entry needs a name", ReleasesField)
		}
		for _, field := range []struct {
			name, val string
		}{{"rtmr1", r.RTMR1}, {"rtmr2", r.RTMR2}} {
			if m, err := hex.DecodeString(field.val); err != nil || len(m) != measurementLen || field.val != strings.ToLower(field.val) {
				return fmt.Errorf("release %s needs a %s of %d lowercase hex bytes", r.Name, field.name, measurementLen)
			}
		}
		if slices.ContainsFunc(p.Releases[:i], func(o TDXRelease) bool { return o.RTMR1 == r.RTMR1 && o.RTMR2 == r.RTMR2 }) {
			return fmt.Errorf("%s repeats %s", ReleasesField, r.Name)
		}
	}
	return nil
}

func (p RouterPins) tdxPins() TDXPins {
	if p.TDX != nil {
		return *p.TDX
	}
	return TinfoilTDXPins()
}

type RouterRelease struct {
	Name        string `json:"name"`
	Digest      string `json:"digest"`
	Measurement string `json:"measurement"`
}

func (r RouterRelease) String() string { return r.Name + " " + r.Measurement }

const (
	hostsField       = "hosts"
	measurementField = "measurement"
	policyField      = "policy"
	vmplField        = "vmpl"
	minTCBField      = "min_tcb"
	measurementLen   = 48
)

// Check judges a verified report: a host, release, policy, VMPL or TCB the pins don't name is an
// anchor.
func (p RouterPins) Check(r TinfoilReport) []Drift {
	var drifts []Drift
	if !slices.Contains(p.Hosts, r.Host) {
		drifts = append(drifts, Drift{Kind: DriftAnchor, Field: hostsField, Pinned: strings.Join(p.Hosts, ", "), Observed: r.Host})
	}
	if r.TDX != nil {
		if !p.tdxPinned(r) {
			drifts = append(drifts, p.releaseDrift(r))
		}
		return drifts
	}
	if !p.Pinned(r.Measurement) {
		drifts = append(drifts, p.releaseDrift(r))
	}
	if observed := policyText(r.Policy); observed != p.Policy {
		drifts = append(drifts, Drift{Kind: DriftAnchor, Field: policyField, Pinned: p.Policy, Observed: observed})
	}
	if r.VMPL != p.VMPL {
		drifts = append(drifts, Drift{Kind: DriftAnchor, Field: vmplField, Pinned: strconv.FormatUint(uint64(p.VMPL), 10), Observed: strconv.FormatUint(uint64(r.VMPL), 10)})
	}
	// why: AMD's Turin TCB levels are on another scale than Genoa's min_tcb.
	if r.FMC == nil && r.TCB.below(p.MinTCB) {
		drifts = append(drifts, Drift{Kind: DriftAnchor, Field: minTCBField, Pinned: p.MinTCB.String(), Observed: r.TCB.String()})
	}
	return drifts
}

// Pinned reports whether a pinned release has measurement m.
func (p RouterPins) Pinned(m string) bool {
	return slices.ContainsFunc(p.Releases, func(r RouterRelease) bool { return r.Measurement == m })
}

func (p RouterPins) Lists(field, observed string) bool {
	return field == ReleasesField && p.Pinned(observed)
}

// releaseDrift serves an unpinned measurement when Sigstore proves Tinfoil's release workflow
// published it at a tag newer than every pinned release. Anything less is an anchor.
func (p RouterPins) releaseDrift(r TinfoilReport) Drift {
	pinned := make([]string, len(p.Releases))
	for i, rel := range p.Releases {
		pinned[i] = rel.String()
	}
	observed := r.Measurement
	if r.TDX != nil {
		if rel, ok := r.Provenance.Release(); ok && rel.TDX != nil && rel.TDX.RTMR1 == r.TDX.RTMR1 && rel.TDX.RTMR2 == r.TDX.RTMR2 {
			observed = rel.Measurement
		} else {
			observed = r.TDX.RTMR1 + ":" + r.TDX.RTMR2
		}
	}
	d := Drift{Kind: DriftAnchor, Field: ReleasesField, Pinned: strings.Join(pinned, ", "), Observed: observed}
	if p.ReleaseRefusal(r) == nil {
		d.Kind = DriftRelease
	}
	return d
}

func (p RouterPins) tdxPinned(r TinfoilReport) bool {
	if r.TDX == nil {
		return false
	}
	for _, tr := range p.tdxPins().Releases {
		if tr.RTMR1 == r.TDX.RTMR1 && tr.RTMR2 == r.TDX.RTMR2 && slices.ContainsFunc(p.Releases, func(rr RouterRelease) bool { return rr.Name == tr.Name }) {
			return true
		}
	}
	rel, ok := r.Provenance.Release()
	return ok && rel.TDX != nil && rel.TDX.RTMR1 == r.TDX.RTMR1 && rel.TDX.RTMR2 == r.TDX.RTMR2 && p.Pinned(rel.Measurement)
}

// ReleaseRefusal is why the report's provenance does not serve its measurement: nothing was proven,
// the proof names another measurement, or the proven tag is not newer than every pin. It is nil when
// an unpinned measurement is served, and for a pinned one says only what the proof lacks.
func (p RouterPins) ReleaseRefusal(r TinfoilReport) error {
	rel, ok := r.Provenance.Release()
	if !ok {
		return r.Provenance.Refusal()
	}
	if r.TDX != nil {
		switch {
		case rel.TDX == nil:
			return fmt.Errorf("%s carries no tdx_measurement", rel.Name())
		case rel.TDX.RTMR1 != r.TDX.RTMR1 || rel.TDX.RTMR2 != r.TDX.RTMR2:
			return fmt.Errorf("%s proves tdx_measurement %s/%s, not the report's", rel.Name(), rel.TDX.RTMR1, rel.TDX.RTMR2)
		case p.Pinned(rel.Measurement):
			return nil
		}
		return p.NewerThanEveryPin(rel.Tag)
	}
	if rel.Measurement != r.Measurement {
		return fmt.Errorf("%s proves measurement %s, not the report's", rel.Name(), rel.Measurement)
	}
	return p.NewerThanEveryPin(rel.Tag)
}

// NewerThanEveryPin is nil when tag is newer than every pinned release's tag, so a proven release
// can never roll the router back to a release the pins once listed. A pinned name without a router
// tag fails closed. cmd/tinfoilpin applies the same rule before it pins.
func (p RouterPins) NewerThanEveryPin(tag string) error {
	if !routerTag.MatchString(tag) {
		return fmt.Errorf("%q is not a vMAJOR.MINOR.PATCH tag", tag)
	}
	for _, r := range p.Releases {
		pinned, ok := strings.CutPrefix(r.Name, RouterReleasePrefix)
		if !ok || !routerTag.MatchString(pinned) {
			return fmt.Errorf("the pinned release %q has no router tag to compare with", r.Name)
		}
		if compareRouterTags(tag, pinned) <= 0 {
			return fmt.Errorf("%s is not newer than the pinned %s, so this is a rollback or a moved tag", tag, pinned)
		}
	}
	return nil
}

// compareRouterTags orders two vMAJOR.MINOR.PATCH tags that routerTag admits.
func compareRouterTags(a, b string) int {
	as, bs := strings.Split(a[1:], "."), strings.Split(b[1:], ".")
	for i := range 3 {
		x, _ := strconv.Atoi(as[i])
		y, _ := strconv.Atoi(bs[i])
		if x != y {
			return x - y
		}
	}
	return 0
}

// Judge refuses the whole report on an anchor, as a router host is one guest: there is no endpoint
// to drop short of the scope. A refusal names why the router's release provenance did not serve it.
func (p RouterPins) Judge(r TinfoilReport) (Verdicts[aci.SPKI], error) {
	drift, err := Enforce(p, r)
	if err != nil {
		if refused := p.ReleaseRefusal(r); !p.Pinned(r.Measurement) && !p.tdxPinned(r) && refused != nil {
			err = fmt.Errorf("%w (release provenance: %w)", err, refused)
		}
		return Verdicts[aci.SPKI]{}, err
	}
	return Verdicts[aci.SPKI]{Endpoints: []Judged[aci.SPKI]{{Endpoint: r.Endpoint, Drift: drift, Verified: r}}}, nil
}

func policyText(policy uint64) string { return fmt.Sprintf("%#x", policy) }

func ParseTinfoilPins(raw []byte) (RouterPins, error) {
	var p RouterPins
	if err := decodePins(raw, &p); err != nil {
		return RouterPins{}, err
	}
	if err := p.check(); err != nil {
		return RouterPins{}, fmt.Errorf("%w: %w", ErrPins, err)
	}
	return p, nil
}

func (p RouterPins) check() error {
	if err := distinctNonEmpty(hostsField, p.Hosts); err != nil {
		return err
	}
	if len(p.Releases) == 0 {
		return fmt.Errorf("%s is missing", ReleasesField)
	}
	for i, r := range p.Releases {
		if r.Name == "" || r.Digest == "" {
			return fmt.Errorf("every %s entry needs a name and a digest", ReleasesField)
		}
		if m, err := hex.DecodeString(r.Measurement); err != nil || len(m) != measurementLen || r.Measurement != strings.ToLower(r.Measurement) {
			return fmt.Errorf("release %s needs a %s of %d lowercase hex bytes", r.Name, measurementField, measurementLen)
		}
		if slices.ContainsFunc(p.Releases[:i], func(o RouterRelease) bool { return o.Measurement == r.Measurement }) {
			return fmt.Errorf("%s repeats %s", ReleasesField, r)
		}
	}
	policy, err := strconv.ParseUint(strings.TrimPrefix(p.Policy, "0x"), 16, 64)
	if err != nil || policyText(policy) != p.Policy {
		return fmt.Errorf("%s %q is not a guest policy in 0x-prefixed lowercase hex", policyField, p.Policy)
	}
	return nil
}

// ObservedTinfoil is the pins a verified report would match, for attest-watch to propose.
func ObservedTinfoil(r TinfoilReport) RouterPins {
	measurement := r.Measurement
	if r.TDX != nil {
		if rel, ok := r.Provenance.Release(); ok && rel.TDX != nil && rel.TDX.RTMR1 == r.TDX.RTMR1 && rel.TDX.RTMR2 == r.TDX.RTMR2 {
			measurement = rel.Measurement
		}
	}
	p := RouterPins{
		Hosts:    []string{r.Host},
		Releases: []RouterRelease{{Measurement: measurement}},
		Policy:   policyText(r.Policy),
		VMPL:     r.VMPL,
	}
	if r.FMC == nil && r.TDX == nil {
		p.MinTCB = r.TCB
	}
	return p
}

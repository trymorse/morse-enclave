package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"morse/backend/internal/aci"
)

const (
	teeTypeTDX        = "tdx"
	reportDataPurpose = "aci.report_data.v1"
)

var (
	ErrTEEType       = errors.New("attestation: tee_type is not tdx")
	ErrKeyset        = errors.New("attestation: workload_keyset is not the well-formed keyset workload_keyset_digest names")
	ErrKeysetExpired = errors.New("attestation: workload_keyset is past not_after")
	ErrReportData    = errors.New("attestation: report_data is not bound to this nonce and keyset")
	ErrNoTLSKey      = errors.New("attestation: the verified Phala keyset lists no TLS key for the gateway host")
)

type PhalaReport struct {
	OSMeasurement
	GatewayAnchors
	Release    Release
	InstanceID string
	RTMR3      Register
	Keyset     aci.Keyset
	VMConfig   VMConfig
	Endpoint   Endpoint[aci.SPKI]
	// why: it is not an error of the verifier: only the pins know whether a release vouches for the refused file.
	Refusal error
}

// VMConfig is the vm_config string a host serializes beside its quote, as dstack does. It is empty when the
// report carries none, or carries it in another form.
type VMConfig string

func declaredVMConfig(raw json.RawMessage) VMConfig {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return ""
	}
	return VMConfig(text)
}

type Workload struct {
	OSMeasurement
	GatewayAnchors
	ComposeHash string `json:"compose_hash"`
	// AppCompose is the compose text whose sha256 is ComposeHash.
	AppCompose string   `json:"-"`
	InstanceID string   `json:"instance_id"`
	RTMR3      Register `json:"rtmr3"`
	TCB        TCB      `json:"tcb"`
	// VMConfig is the VM shape the host declared beside its quote. The quote does not cover it.
	VMConfig VMConfig `json:"vm_config,omitempty"`
}

type phalaReport struct {
	APIVersion  *string `json:"api_version"`
	Attestation struct {
		TEEType          string `json:"tee_type"`
		ReportData       string `json:"report_data"`
		SourceProvenance struct {
			RepoURL    string `json:"repo_url"`
			RepoCommit string `json:"repo_commit"`
		} `json:"source_provenance"`
		Evidence dstackEvidence `json:"evidence"`
	} `json:"attestation"`
}

type dstackEvidence struct {
	Quote      string          `json:"quote"`
	EventLog   json.RawMessage `json:"event_log"`
	AppCompose string          `json:"app_compose"`
	VMConfig   json.RawMessage `json:"vm_config"`
}

func ReportData(keysetDigest aci.Hash, n Nonce) [sha256.Size]byte {
	statement := `{"keyset_digest":"` + keysetDigest.String() + `","nonce":"` + n.String() + `","purpose":"` + reportDataPurpose + `"}`
	return sha256.Sum256([]byte(statement))
}

func (p Policy) VerifyPhala(ctx context.Context, raw []byte, nonce Nonce, host string) (PhalaReport, error) {
	v, err := p.VerifyPhalaUnboundToHost(ctx, raw, nonce)
	if err != nil {
		return PhalaReport{}, err
	}
	for _, k := range v.Keyset.TLSKeys {
		if k.Domain == host {
			v.Endpoint.Keys = append(v.Endpoint.Keys, k.SPKI)
		}
	}
	if len(v.Endpoint.Keys) == 0 {
		return PhalaReport{}, fmt.Errorf("%w %s", ErrNoTLSKey, host)
	}
	return v, nil
}

func (p Policy) VerifyPhalaUnboundToHost(ctx context.Context, raw []byte, nonce Nonce) (PhalaReport, error) {
	var r phalaReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return PhalaReport{}, fmt.Errorf("attestation: report is not JSON: %w", err)
	}
	a := r.Attestation
	now := p.now()

	if r.APIVersion == nil || *r.APIVersion != sessionAPIVersion {
		return PhalaReport{}, fmt.Errorf("%w: api_version %s, not %s", ErrUnreadable, jsonOrAbsent(r.APIVersion), sessionAPIVersion)
	}
	if a.TEEType != teeTypeTDX {
		return PhalaReport{}, fmt.Errorf("%w: %q", ErrTEEType, a.TEEType)
	}
	keyset, err := aci.ParseKeyset(raw)
	if err != nil {
		return PhalaReport{}, fmt.Errorf("%w: %w", ErrKeyset, err)
	}
	if !now.Before(keyset.NotAfter) {
		return PhalaReport{}, fmt.Errorf("%w: not_after %s, now %s", ErrKeysetExpired, keyset.NotAfter.Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	bound := ReportData(keyset.Digest, nonce)
	if a.ReportData != hex.EncodeToString(bound[:]) {
		return PhalaReport{}, fmt.Errorf("%w: report_data %s, nonce %s, keyset %s", ErrReportData, a.ReportData, nonce, keyset.Digest)
	}
	var want [quoteReportDataLen]byte
	copy(want[:], bound[:])
	w, err := p.measure(ctx, a.Evidence, want, now, requireUpToDate)
	if err != nil {
		return PhalaReport{}, err
	}
	prov := a.SourceProvenance
	release, refusal := PhalaRelease(a.Evidence.AppCompose, prov.RepoURL, prov.RepoCommit)
	if errors.Is(refusal, errSourceClaim) {
		return PhalaReport{}, refusal
	}
	release.ComposeHash = w.ComposeHash
	return PhalaReport{
		OSMeasurement:  w.OSMeasurement,
		GatewayAnchors: w.GatewayAnchors,
		Release:        release,
		Refusal:        refusal,
		InstanceID:     w.InstanceID,
		RTMR3:          w.RTMR3,
		Keyset:         keyset,
		VMConfig:       w.VMConfig,
		Endpoint:       Endpoint[aci.SPKI]{ID: keyset.Digest.String(), NotAfter: keyset.NotAfter},
	}, nil
}

func (p Policy) measure(ctx context.Context, ev dstackEvidence, want [quoteReportDataLen]byte, now time.Time, tcb tcbPolicy) (Workload, error) {
	quote, err := hex.DecodeString(ev.Quote)
	if err != nil {
		return Workload{}, fmt.Errorf("%w: quote is not hex: %w", ErrQuote, err)
	}
	body, standing, err := p.quoteBoundTo(ctx, quote, want, now, tcb)
	if err != nil {
		return Workload{}, err
	}
	events, err := parseEventLog(ev.EventLog)
	if err != nil {
		return Workload{}, err
	}
	m := measured(body)
	if replayed := replayRuntime(events); Register(replayed) != m.RTMR3 {
		return Workload{}, fmt.Errorf("%w: replay %x, quote %s", ErrEventLog, replayed, m.RTMR3)
	}
	runtime, err := runtimeMeasurements(events)
	if err != nil {
		return Workload{}, err
	}
	composeHash := sha256.Sum256([]byte(ev.AppCompose))
	if !bytes.Equal(composeHash[:], runtime.composeHash) {
		return Workload{}, fmt.Errorf("%w: sha256(app_compose) %x, measured %x", ErrComposeHash, composeHash, runtime.composeHash)
	}
	if err := checkConfigID(body.GetMrConfigId(), configBinding{composeHash: composeHash, appID: runtime.appID, instanceID: runtime.instanceID, gpuPolicyHash: runtime.gpuPolicyHash, appCompose: ev.AppCompose}); err != nil {
		return Workload{}, err
	}
	keyProvider, err := keyProviderID(runtime.keyProvider)
	if err != nil {
		return Workload{}, err
	}
	return Workload{
		OSMeasurement:  OSMeasurement{OSImageHash: hex.EncodeToString(runtime.osImageHash), Boot: m.Boot},
		GatewayAnchors: GatewayAnchors{TDAttributes: m.TDAttributes, AppID: hex.EncodeToString(runtime.appID), KeyProviderID: keyProvider},
		ComposeHash:    hex.EncodeToString(composeHash[:]),
		AppCompose:     ev.AppCompose,
		InstanceID:     hex.EncodeToString(runtime.instanceID),
		RTMR3:          m.RTMR3,
		TCB:            standing,
		VMConfig:       declaredVMConfig(ev.VMConfig),
	}, nil
}

var errSourceClaim = errors.New("the report claims another source")

// why: a refused file shows its launcher image only when it writes the claimed source, so no refusal names
// an image the compose does not tie to that source.
func PhalaRelease(compose, repoURL, repoCommit string) (Release, error) {
	release := Release{Source: repoURL + sourceCommitSep + repoCommit}
	l, err := checkProvenance(compose, repoURL, repoCommit)
	if err == nil {
		release.LauncherImage = l.image
		return release, nil
	}
	if c, parsed := ParseAppCompose(compose); parsed == nil {
		if l, read := c.namedLauncher(); read == nil && l.repoURL == repoURL && l.commit == repoCommit {
			release.LauncherImage = l.image
		}
		if override := c.sourceOverride(); override != nil && !errors.Is(err, ErrSourceOverride) {
			err = fmt.Errorf("%w; %w", err, override)
		}
	}
	return release, err
}

func checkProvenance(compose, repoURL, repoCommit string) (launcher, error) {
	l, plain, allowed, err := plainLauncher(compose)
	if err != nil {
		return launcher{}, fmt.Errorf("%w: %w", ErrProvenance, err)
	}
	if l.repoURL != repoURL || l.commit != repoCommit {
		return launcher{}, fmt.Errorf("%w: %w: the launcher service %s builds %s%s%s, the report claims %s%s%s", ErrProvenance, errSourceClaim, l.service, l.repoURL, sourceCommitSep, l.commit, repoURL, sourceCommitSep, repoCommit)
	}
	if err := checkDeployerOverrides(plain, allowed); err != nil {
		return launcher{}, fmt.Errorf("%w: %w", ErrProvenance, err)
	}
	return l, nil
}

func plainLauncher(compose string) (launcher, plainCompose, []string, error) {
	c, err := parseManifest(compose)
	if err != nil {
		return launcher{}, plainCompose{}, nil, err
	}
	plain, err := readPlainCompose(c.file)
	if errors.Is(err, errNotYAML) {
		return launcher{}, plainCompose{}, nil, err
	}
	if err != nil {
		return launcher{}, plainCompose{}, nil, fmt.Errorf("docker_compose_file is not plain YAML: %w", err)
	}
	l, err := AppCompose{AllowedEnvs: c.AllowedEnvs, Services: plain.read()}.launcher()
	if err != nil {
		return launcher{}, plainCompose{}, nil, err
	}
	if !plain.services[l.service].writtenHere {
		return launcher{}, plainCompose{}, nil, fmt.Errorf("service %s brings its image or environment in through an alias or a merge key, want them written in it", l.service)
	}
	return l, plain, c.AllowedEnvs, nil
}

func jsonOrAbsent(s *string) string {
	if s == nil {
		return "absent"
	}
	return strconv.Quote(*s)
}

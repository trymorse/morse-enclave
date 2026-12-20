package attestation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	spb "github.com/google/go-sev-guest/proto/sevsnp"
	pb "github.com/google/go-tdx-guest/proto/tdx"

	"morse/backend/internal/exactjson"
	"morse/backend/internal/pinsig"
)

// why: Tinfoil's signed list puts each CHIP_ID in a class with a rule. A member of a rule this build
// doesn't know could be a restriction it would not apply, so rules are read strictly.

const (
	TinfoilPlatformCollateral  = "https://tinfoil.sh/collateral/sigstore-platform/v1"
	TinfoilFreshnessCollateral = "https://tinfoil.sh/collateral/sigstore-freshness/v1"
	platformFreshnessID        = "platform-freshness"
	platformPredicate          = "https://tinfoil.sh/predicate/platform-endorsements/v1"
	freshnessPredicate         = "https://tinfoil.sh/predicate/freshness-witness/v1"
	platformRepo               = "tinfoilsh/cvmimage"
	snpPlatform                = "sev-snp"
	tdxPlatform                = "tdx"
	// why: Tinfoil's verifier takes a witness this old by its Rekor time, and this far ahead of the clock.
	freshnessMaxAge = 7 * 24 * time.Hour
	freshnessSkew   = 5 * time.Minute
)

var ErrTinfoilPlatform = errors.New("attestation: Tinfoil's signed platform list does not clear the chip")

// why: the identity the live platform collateral's certificate carried on 2026-11-21, tag platform-v0.1.15.
// platform-v0.1.21 (2026-12-19) was started by its tag's push instead of a dispatch: platform-release.yml
// takes both, and either way publishes only from a platform-vX.Y.Z tag on main.
var PlatformSigner = pinsig.Identity{
	Issuer:              "https://token.actions.githubusercontent.com",
	SourceRepositoryURI: "https://github.com/tinfoilsh/cvmimage",
	SourceRepositoryID:  "902195777",
	SourceOwnerID:       "168487856",
	Workflow:            ".github/workflows/platform-release.yml",
	Triggers:            []string{"workflow_dispatch", "push"},
}

// why: the identity the live platform-freshness collateral's certificate carried on 2026-12-05.
var freshnessSigner = pinsig.Identity{
	Issuer:              "https://token.actions.githubusercontent.com",
	SourceRepositoryURI: "https://github.com/tinfoilsh/freshness-witness",
	SourceRepositoryID:  "1294666274",
	SourceOwnerID:       "168487856",
	Workflow:            ".github/workflows/freshness.yml",
	Ref:                 pinsig.ExactRef("refs/heads/main"),
	Triggers:            []string{"workflow_dispatch"},
}

var platformTag = regexp.MustCompile(`^platform-v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func (c TinfoilCollateral) Platform() bool {
	return c.Format == TinfoilPlatformCollateral || c.Format == TinfoilFreshnessCollateral && c.ID == platformFreshnessID
}

type PlatformList struct {
	Tag       string
	Statement []byte
	subject   string
	digest    string
}

func (d TinfoilNonced) sigstoreBundle(match func(TinfoilCollateral) bool, what string) (exactjson.Value, error) {
	i := slices.IndexFunc(d.Collateral, match)
	if i < 0 {
		return exactjson.Value{}, fmt.Errorf("%w: the document carries no %s", ErrTinfoilPlatform, what)
	}
	data := exactjson.Parse(d.Collateral[i].Data)
	if !data.Has("sigstore_bundle") {
		return exactjson.Value{}, fmt.Errorf("%w: the %s carries no sigstore_bundle", ErrTinfoilPlatform, what)
	}
	return data, nil
}

func signedStatement(bundle []byte, root pinsig.TrustRoot, id pinsig.Identity, predicate string) (statement exactjson.Value, payload []byte, subject, digest string, logged time.Time, err error) {
	env, rec, err := pinsig.VerifyDSSE(bundle, root, id)
	if err != nil {
		return statement, nil, "", "", logged, fmt.Errorf("%w: %w", ErrTinfoilPlatform, err)
	}
	statement = exactjson.Parse(env.Payload)
	typ, predicateType := statement.Key("_type").Text(), statement.Key("predicateType").Text()
	subjects := statement.Key("subject").Items()
	if statement.Err() != nil || env.PayloadType != inTotoPayload || typ != inTotoStatement || predicateType != predicate || len(subjects) != 1 {
		return statement, nil, "", "", logged, fmt.Errorf("%w: the signed payload is not an in-toto statement of %s over one file", ErrTinfoilPlatform, predicate)
	}
	subject, digest = subjects[0].Key("name").Text(), subjects[0].Key("digest").Key("sha256").Text()
	if statement.Err() != nil || !digestShape.MatchString(digest) {
		return statement, nil, "", "", logged, fmt.Errorf("%w: the statement's subject has no name and sha256", ErrTinfoilPlatform)
	}
	return statement, env.Payload, subject, digest, rec.IntegratedTime, nil
}

func (d TinfoilNonced) VerifyPlatformList(root pinsig.TrustRoot) (PlatformList, error) {
	data, err := d.sigstoreBundle(func(c TinfoilCollateral) bool { return c.Format == TinfoilPlatformCollateral }, "platform list")
	if err != nil {
		return PlatformList{}, err
	}
	tag := data.Key("tag").Text()
	if data.Err() != nil || !platformTag.MatchString(tag) {
		return PlatformList{}, fmt.Errorf("%w: tag %q is not platform-vMAJOR.MINOR.PATCH", ErrTinfoilPlatform, tag)
	}
	signer := PlatformSigner
	signer.Ref = pinsig.ExactRef("refs/tags/" + tag)
	_, payload, subject, digest, _, err := signedStatement(data.Key("sigstore_bundle").Raw(), root, signer, platformPredicate)
	if err != nil {
		return PlatformList{}, err
	}
	return PlatformList{Tag: tag, Statement: payload, subject: subject, digest: digest}, nil
}

func (d TinfoilNonced) verifyFreshness(list PlatformList, root pinsig.TrustRoot, now time.Time) (time.Time, error) {
	data, err := d.sigstoreBundle(func(c TinfoilCollateral) bool {
		return c.Format == TinfoilFreshnessCollateral && c.ID == platformFreshnessID
	}, "platform freshness witness")
	if err != nil {
		return time.Time{}, err
	}
	statement, _, subject, digest, logged, err := signedStatement(data.Key("sigstore_bundle").Raw(), root, freshnessSigner, freshnessPredicate)
	if err != nil {
		return time.Time{}, err
	}
	endorses := statement.Key("predicate").Key("endorses")
	repo, tag := endorses.Key("repo").Text(), endorses.Key("tag").Text()
	name, endorsed := endorses.Key("subject").Key("name").Text(), endorses.Key("subject").Key("digest").Text()
	if statement.Err() != nil || repo != platformRepo || tag != list.Tag || subject != list.subject || digest != list.digest || name != list.subject || endorsed != "sha256:"+list.digest {
		return time.Time{}, fmt.Errorf("%w: the freshness witness is for another list than %s", ErrTinfoilPlatform, list.Tag)
	}
	if logged.IsZero() || logged.After(now.Add(freshnessSkew)) || now.Sub(logged) > freshnessMaxAge {
		return time.Time{}, fmt.Errorf("%w: the freshness witness was logged at %s, not within the last %s", ErrTinfoilPlatform, logged.UTC().Format(time.RFC3339), freshnessMaxAge)
	}
	return logged.Add(freshnessMaxAge), nil
}

func (p Policy) checkTinfoilPlatform(report *spb.Report, d TinfoilNonced) (time.Time, error) {
	root, err := pinsig.PublicGood()
	if err != nil {
		return time.Time{}, err
	}
	list, err := d.VerifyPlatformList(root)
	if err != nil {
		return time.Time{}, err
	}
	until, err := d.verifyFreshness(list, root, p.now())
	if err != nil {
		return time.Time{}, err
	}
	rule, err := turinClassRule(list.Statement, hex.EncodeToString(report.GetChipId()))
	if err != nil {
		return time.Time{}, err
	}
	if err := rule.refuse(report); err != nil {
		return time.Time{}, fmt.Errorf("%w: class %s of %s: %w", ErrTinfoilPlatform, rule.name, list.Tag, err)
	}
	return until, nil
}

type classRule struct {
	name                                   string
	build                                  uint32
	apiMajor, apiMinor, abiMajor, abiMinor uint8
	guestSVN, vmpl                         uint32
	tcb, launchTCB                         turinTCB
	guestPolicy, platformInfo              uint64
	provisional                            bool
	hostData, imageID, familyID            []byte
	launchMitigations, currentMitigations  uint64
}

type ruleReader struct{ err error }

func (r *ruleReader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf(format, args...)
	}
}

func (r *ruleReader) object(raw json.RawMessage, path string, known ...string) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &m) != nil {
		r.fail("%s is not an object", path)
		return nil
	}
	for name := range m {
		if !slices.Contains(known, name) {
			r.fail("%s.%s is a member this build doesn't know", path, name)
		}
	}
	return m
}

func (r *ruleReader) number(m map[string]json.RawMessage, name string, max uint64) uint64 {
	v := exactjson.Parse(m[name])
	if len(m[name]) == 0 || m[name][0] == '"' {
		r.fail("%s is not a number", name)
		return 0
	}
	if n := v.Uint(); v.Err() == nil && n <= max {
		return n
	}
	r.fail("%s is not a whole number from 0 to %d", name, max)
	return 0
}

// why: Tinfoil's reader takes an absent boolean in a rule as false.
func (r *ruleReader) flag(m map[string]json.RawMessage, name string) uint64 {
	switch string(m[name]) {
	case "true":
		return 1
	case "false", "":
	default:
		r.fail("%s is not a boolean", name)
	}
	return 0
}

func (r *ruleReader) bits(m map[string]json.RawMessage, from int, names ...string) uint64 {
	var out uint64
	for i, name := range names {
		out |= r.flag(m, name) << (from + i)
	}
	return out
}

func (r *ruleReader) version(m map[string]json.RawMessage, name string) (uint8, uint8) {
	v := exactjson.Parse(m[name])
	major, minor, found := strings.Cut(v.Text(), ".")
	a, errA := strconv.ParseUint(major, 10, 8)
	b, errB := strconv.ParseUint(minor, 10, 8)
	if v.Err() != nil || !found || errA != nil || errB != nil || major[0] == '+' || minor[0] == '+' {
		r.fail("%s is not a maj.min version", name)
	}
	return uint8(a), uint8(b)
}

func (r *ruleReader) hex(m map[string]json.RawMessage, name string, length int) []byte {
	v := exactjson.Parse(m[name])
	out, err := hex.DecodeString(v.Text())
	if v.Err() != nil || err != nil || len(out) != length {
		r.fail("%s is not %d bytes of hex", name, length)
	}
	return out
}

func (r *ruleReader) turinTCB(raw json.RawMessage, path string) turinTCB {
	m := r.object(raw, path, "fmc_spl", "bl_spl", "tee_spl", "snp_spl", "ucode_spl")
	level := func(name string) uint8 { return uint8(r.number(m, name, 255)) }
	return turinTCB{fmc: level("fmc_spl"), bootloader: level("bl_spl"), tee: level("tee_spl"), snp: level("snp_spl"), microcode: level("ucode_spl")}
}

func turinClassRule(statement []byte, chip string) (classRule, error) {
	predicate := exactjson.Parse(statement).Key("predicate")
	class := predicate.Key("machines")
	if class.Err() == nil && !class.Has(chip) {
		return classRule{}, fmt.Errorf("%w: chip %s... is not in the list", ErrTinfoilPlatform, chip[:16])
	}
	name := class.Key(chip).Text()
	policy := predicate.Key("policies").Key(name)
	if err := policy.Err(); err != nil {
		return classRule{}, fmt.Errorf("%w: chip %s... has no class rule: %w", ErrTinfoilPlatform, chip[:16], err)
	}
	r := &ruleReader{}
	top := r.object(policy.Raw(), name, "platform", "sev_snp")
	if string(top["platform"]) != `"`+snpPlatform+`"` {
		r.fail("%s.platform is not %s", name, snpPlatform)
	}
	m := r.object(top["sev_snp"], "sev_snp", "minimum_build", "minimum_api_version", "minimum_abi_version", "minimum_guest_svn", "minimum_tcb", "minimum_launch_tcb", "guest_policy", "platform_info", "permit_provisional_firmware", "vmpl", "host_data", "image_id", "family_id", "minimum_launch_mitigation_vector", "minimum_current_mitigation_vector")
	guest := r.object(m["guest_policy"], "guest_policy", "debug", "smt", "migrate_ma", "single_socket", "cxl_allowed", "mem_aes256_xts", "rapl_dis", "ciphertext_hiding_dram", "page_swap_disable")
	platform := r.object(m["platform_info"], "platform_info", "smt_enabled", "tsme_enabled", "ecc_enabled", "rapl_disabled", "ciphertext_hiding_dram", "alias_check_complete", "iommu_write_safe", "tio_enabled")
	const wide = 1<<53 - 1
	rule := classRule{
		name:        name,
		build:       uint32(r.number(m, "minimum_build", 255)),
		guestSVN:    uint32(r.number(m, "minimum_guest_svn", 1<<32-1)),
		vmpl:        uint32(r.number(m, "vmpl", 3)),
		tcb:         r.turinTCB(m["minimum_tcb"], "minimum_tcb"),
		launchTCB:   r.turinTCB(m["minimum_launch_tcb"], "minimum_launch_tcb"),
		provisional: r.flag(m, "permit_provisional_firmware") == 1,
		// why: AMD's guest policy bit 17 is reserved and always set; the low 16 bits are the ABI floor.
		guestPolicy:        1<<17 | r.bits(guest, 16, "smt") | r.bits(guest, 18, "migrate_ma", "debug", "single_socket", "cxl_allowed", "mem_aes256_xts", "rapl_dis", "ciphertext_hiding_dram", "page_swap_disable"),
		platformInfo:       r.bits(platform, 0, "smt_enabled", "tsme_enabled", "ecc_enabled", "rapl_disabled", "ciphertext_hiding_dram", "alias_check_complete", "iommu_write_safe", "tio_enabled"),
		hostData:           r.hex(m, "host_data", 32),
		imageID:            r.hex(m, "image_id", 16),
		familyID:           r.hex(m, "family_id", 16),
		launchMitigations:  r.number(m, "minimum_launch_mitigation_vector", wide),
		currentMitigations: r.number(m, "minimum_current_mitigation_vector", wide),
	}
	rule.apiMajor, rule.apiMinor = r.version(m, "minimum_api_version")
	rule.abiMajor, rule.abiMinor = r.version(m, "minimum_abi_version")
	if r.err != nil {
		return classRule{}, fmt.Errorf("%w: class %s's rule: %w", ErrTinfoilPlatform, name, r.err)
	}
	return rule, nil
}

// why: as Tinfoil reads a class rule, guest policy and platform flags match exactly and minimums are floors.
func (c classRule) refuse(report *spb.Report) error {
	policy := report.GetPolicy()
	older := func(major, minor, minMajor, minMinor uint32) bool {
		return major < minMajor || major == minMajor && minor < minMinor
	}
	zero := func(b []byte) bool { return bytes.Count(b, []byte{0}) == len(b) }
	running := firmware{report.GetCurrentMajor(), report.GetCurrentMinor(), report.GetCurrentBuild()}
	switch {
	case running.build < c.build || older(running.major, running.minor, uint32(c.apiMajor), uint32(c.apiMinor)):
		return fmt.Errorf("firmware %s is under %d.%d build %d", running, c.apiMajor, c.apiMinor, c.build)
	case policy&^uint64(0xffff) != c.guestPolicy || older(uint32(policy>>8&0xff), uint32(policy&0xff), uint32(c.abiMajor), uint32(c.abiMinor)):
		return fmt.Errorf("guest policy %#x is not the class's", policy)
	case report.GetPlatformInfo() != c.platformInfo:
		return fmt.Errorf("platform flags %#x are not the class's %#x", report.GetPlatformInfo(), c.platformInfo)
	case report.GetGuestSvn() < c.guestSVN:
		return fmt.Errorf("guest SVN %d is under %d", report.GetGuestSvn(), c.guestSVN)
	case !c.provisional && (running != firmware{report.GetCommittedMajor(), report.GetCommittedMinor(), report.GetCommittedBuild()} || report.GetCurrentTcb() != report.GetCommittedTcb()):
		return errors.New("the firmware is provisional")
	case readTurinTCB(report.GetReportedTcb()).below(c.tcb) || readTurinTCB(report.GetCurrentTcb()).below(c.tcb) || readTurinTCB(report.GetCommittedTcb()).below(c.tcb):
		return fmt.Errorf("a TCB is under %s", c.tcb)
	case readTurinTCB(report.GetLaunchTcb()).below(c.launchTCB):
		return fmt.Errorf("the launch TCB is under %s", c.launchTCB)
	case report.GetVmpl() != c.vmpl:
		return fmt.Errorf("VMPL %d is not %d", report.GetVmpl(), c.vmpl)
	case !bytes.Equal(report.GetHostData(), c.hostData) || !bytes.Equal(report.GetImageId(), c.imageID) || !bytes.Equal(report.GetFamilyId(), c.familyID):
		return errors.New("host_data, image_id or family_id is not the class's")
	case report.GetLaunchMitVector()&c.launchMitigations != c.launchMitigations || report.GetCurrentMitVector()&c.currentMitigations != c.currentMitigations:
		return errors.New("a mitigation vector lacks a required bit")
	case report.GetSignerInfo()&1 != 0 || !zero(report.GetIdKeyDigest()) || !zero(report.GetAuthorKeyDigest()):
		return errors.New("the guest was launched with an ID block or an author key")
	}
	return nil
}

type tdxRule struct {
	name           string
	qeVendorID     []byte
	minTEETCBSVN   []byte
	mrSeam         []byte
	tdAttributes   []byte
	xfam           []byte
	minEvalDataNum int
	mrtd           []byte
	rtmr0          []byte
}

func (r *ruleReader) stringList(raw json.RawMessage, path string) []string {
	var out []string
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &out) != nil {
		r.fail("%s is not a list of strings", path)
		return nil
	}
	return out
}

func tdxClassRule(statement []byte, ppid string) (tdxRule, error) {
	short := ppid[:min(16, len(ppid))]
	predicate := exactjson.Parse(statement).Key("predicate")
	class := predicate.Key("machines")
	if class.Err() == nil && !class.Has(ppid) {
		return tdxRule{}, fmt.Errorf("%w: chip %s... is not in the list", ErrTinfoilPlatform, short)
	}
	name := class.Key(ppid).Text()
	policy := predicate.Key("policies").Key(name)
	if err := policy.Err(); err != nil {
		return tdxRule{}, fmt.Errorf("%w: chip %s... has no class rule: %w", ErrTinfoilPlatform, short, err)
	}
	r := &ruleReader{}
	top := r.object(policy.Raw(), name, "platform", "tdx")
	if string(top["platform"]) != `"`+tdxPlatform+`"` {
		r.fail("%s.platform is not %s", name, tdxPlatform)
	}
	m := r.object(top["tdx"], "tdx", "qe_vendor_id", "minimum_tee_tcb_svn", "mr_seam", "td_attributes", "xfam", "minimum_tcb_evaluation_data_number", "platform_measurements")
	allowedShapes := r.stringList(m["platform_measurements"], "platform_measurements")
	if !slices.Contains(allowedShapes, tdxRouterShape) {
		r.fail("platform_measurements does not allow %s", tdxRouterShape)
	}
	shape := predicate.Key("measurements").Key(tdxRouterShape)
	if err := shape.Err(); err != nil {
		r.fail("measurements.%s is missing: %v", tdxRouterShape, err)
	}
	var shapeObj map[string]json.RawMessage
	if shape.Err() == nil {
		shapeObj = r.object(shape.Raw(), "measurements."+tdxRouterShape, "mrtd", "rtmr0", "shape")
	}
	rule := tdxRule{
		name:           name,
		qeVendorID:     r.hex(m, "qe_vendor_id", 16),
		minTEETCBSVN:   r.hex(m, "minimum_tee_tcb_svn", 16),
		mrSeam:         r.hex(m, "mr_seam", tdxRegisterLen),
		tdAttributes:   r.hex(m, "td_attributes", 8),
		xfam:           r.hex(m, "xfam", 8),
		minEvalDataNum: int(r.number(m, "minimum_tcb_evaluation_data_number", 1<<31-1)),
		mrtd:           r.hex(shapeObj, "mrtd", tdxRegisterLen),
		rtmr0:          r.hex(shapeObj, "rtmr0", tdxRegisterLen),
	}
	if r.err != nil {
		return tdxRule{}, fmt.Errorf("%w: class %s's rule: %w", ErrTinfoilPlatform, name, r.err)
	}
	return rule, nil
}

func (c tdxRule) refuse(quote *pb.QuoteV4, evalDataNumber int) error {
	header := quote.GetHeader()
	body := quote.GetTdQuoteBody()
	rtmrs := body.GetRtmrs()
	switch {
	case !bytes.Equal(header.GetQeVendorId(), c.qeVendorID):
		return fmt.Errorf("QE vendor %x is not the class's %x", header.GetQeVendorId(), c.qeVendorID)
	case !bytes.Equal(body.GetTdAttributes(), c.tdAttributes):
		return fmt.Errorf("td_attributes %x is not the class's %x", body.GetTdAttributes(), c.tdAttributes)
	case !bytes.Equal(body.GetXfam(), c.xfam):
		return fmt.Errorf("xfam %x is not the class's %x", body.GetXfam(), c.xfam)
	case !bytes.Equal(body.GetMrSeam(), c.mrSeam):
		return fmt.Errorf("MRSEAM %x is not the class's %x", body.GetMrSeam(), c.mrSeam)
	case !bytesAtLeast(body.GetTeeTcbSvn(), c.minTEETCBSVN):
		return fmt.Errorf("tee_tcb_svn %x is under the class's %x", body.GetTeeTcbSvn(), c.minTEETCBSVN)
	case evalDataNumber < c.minEvalDataNum:
		return fmt.Errorf("tcbEvaluationDataNumber %d is under the class's %d", evalDataNumber, c.minEvalDataNum)
	case !bytes.Equal(body.GetMrTd(), c.mrtd) || len(rtmrs) == 0 || !bytes.Equal(rtmrs[0], c.rtmr0):
		return fmt.Errorf("MRTD/RTMR0 does not match %s", tdxRouterShape)
	}
	return nil
}

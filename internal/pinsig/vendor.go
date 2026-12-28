package pinsig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"morse/backend/internal/jcs"
	"morse/backend/internal/sigstore/rekorv2"
)

// why: deployed enclaves parse earlier statements and v6/phala_server_images.json strictly with DisallowUnknownFields,
// so adding TDX boot registers to Phala's model server image list takes a v7 format beside v6 and v5.
type VendorFormat string

const (
	VendorV5 VendorFormat = "morse-vendor-pins-v5"
	VendorV6 VendorFormat = "morse-vendor-pins-v6"
	VendorV7 VendorFormat = "morse-vendor-pins-v7"
)

const (
	PhalaServerImagesFile   = "v6/phala_server_images.json"
	PhalaServerImagesV7File = "v7/phala_server_images.json"
)

var VendorFiles = [...]string{
	"v5/phala_pins.json",
	"v4/near_pins.json",
	"v4/tinfoil_pins.json",
	"v4/phala_model_pins.json",
}

func (f VendorFormat) Files() []string {
	switch f {
	case VendorV5:
		return VendorFiles[:]
	case VendorV6:
		return append(VendorFiles[:len(VendorFiles):len(VendorFiles)], PhalaServerImagesFile)
	case VendorV7:
		return append(VendorFiles[:len(VendorFiles):len(VendorFiles)], PhalaServerImagesV7File)
	}
	panic(fmt.Sprintf("pinsig: unknown vendor format %q", string(f)))
}

// VendorStatement is a signed vendor pins statement: the sha256 of the JCS bytes of each vendor pins file,
// at one commit of the pins repository.
type VendorStatement struct {
	Format     VendorFormat
	Sequence   uint64
	PinsCommit string
	Time       time.Time
	digests    map[string][sha256.Size]byte
}

func ParseVendorStatement(raw []byte, want VendorFormat) (VendorStatement, error) {
	fields, err := canonicalFields(raw, "files", "pins_commit", "sequence", "time", "type")
	if err != nil {
		return VendorStatement{}, err
	}
	var (
		typ, at string
		st      = VendorStatement{Format: want}
		files   json.RawMessage
	)
	for key, into := range map[string]any{"type": &typ, "sequence": &st.Sequence, "pins_commit": &st.PinsCommit, "time": &at, "files": &files} {
		if err := json.Unmarshal(fields[key], into); err != nil {
			return VendorStatement{}, fmt.Errorf("%w: %s: %v", ErrStatement, key, err)
		}
	}
	if VendorFormat(typ) != want {
		return VendorStatement{}, fmt.Errorf("%w: type %q is not %s", ErrStatement, typ, want)
	}
	if err := checkHeader(st.PinsCommit, at, &st.Time); err != nil {
		return VendorStatement{}, err
	}
	listed, err := exactFields(files, want.Files()...)
	if err != nil {
		return VendorStatement{}, fmt.Errorf("%w: files: %v", ErrStatement, err)
	}
	st.digests = map[string][sha256.Size]byte{}
	for _, path := range want.Files() {
		sum, err := lowercaseSHA256(listed[path])
		if err != nil {
			return VendorStatement{}, fmt.Errorf("%w: %s: %v", ErrStatement, path, err)
		}
		st.digests[path] = sum
	}
	return st, nil
}

func (s VendorStatement) Digest(path string) string {
	d, ok := s.digests[path]
	if !ok {
		return ""
	}
	return hex.EncodeToString(d[:])
}

// CheckFile returns the JCS bytes of the file at path when they hash to the digest the statement lists. Those
// are the bytes the signer vouched for, so a caller parses them and never the raw file.
func (s VendorStatement) CheckFile(path string, raw []byte) ([]byte, error) {
	want, ok := s.digests[path]
	if !ok {
		return nil, fmt.Errorf("%w: the statement lists no %s", ErrStatement, path)
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrStatement, path, err)
	}
	if sha256.Sum256(canonical) != want {
		return nil, fmt.Errorf("%w: %s is not the file the statement lists", ErrStatement, path)
	}
	return canonical, nil
}

type Signer struct {
	Root      TrustRoot
	Identity  Identity
	Witnesses rekorv2.WitnessPolicy
}

// VerifyVendor checks the Rekor v2 bundle over a vendor statement and parses it. Like Verify, the statement
// must name the commit the signing run built from, and the time it returns is the certificate's NotBefore.
func VerifyVendor(statement, bundle []byte, want VendorFormat, signer Signer) (VendorStatement, time.Time, error) {
	rec, err := VerifyBundleV2(statement, bundle, signer.Root, signer.Identity, signer.Witnesses)
	if err != nil {
		return VendorStatement{}, time.Time{}, err
	}
	st, err := ParseVendorStatement(statement, want)
	if err != nil {
		return VendorStatement{}, time.Time{}, err
	}
	if st.PinsCommit != rec.SourceDigest {
		return VendorStatement{}, time.Time{}, fmt.Errorf("%w: pins_commit %s is not the commit the signer built from, %s", ErrStatement, st.PinsCommit, rec.SourceDigest)
	}
	return st, rec.NotBefore, nil
}

// AdmitVendor is Admit for a vendor statement, which names no environment: its sequence is at or above the
// floor, and it was signed (the time VerifyVendor returns) at or before now and no more than maxAge before.
// now must come from a source the host cannot move.
func AdmitVendor(st VendorStatement, floor uint64, signed, now time.Time, maxAge time.Duration) error {
	return admitWindow(st.Sequence, floor, signed, now, maxAge)
}

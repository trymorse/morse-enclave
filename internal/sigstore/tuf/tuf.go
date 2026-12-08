// Package tuf runs the TUF client workflow over metadata that the caller
// supplies, at a reference time that the caller supplies. It reads no
// network, disk or wall clock, so the enclave, which has none of them,
// and the host run the same code.
package tuf

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

//go:embed sigstore-root-16.json
var sigstoreRoot []byte

// SigstoreRoot returns root.json version 16 of Sigstore's public-good TUF
// repository, which expires on 2027-04-22. It returns a copy, so no caller
// can change the root that every other caller trusts.
func SigstoreRoot() []byte { return append([]byte(nil), sigstoreRoot...) }

// Set is the metadata the host fetched, in the order the workflow reads it.
type Set struct {
	// Roots holds every root after the trusted one, oldest first. It is
	// empty when the trusted root is the newest.
	Roots       [][]byte `json:"roots"`
	Timestamp   []byte   `json:"timestamp"`
	Snapshot    []byte   `json:"snapshot"`
	Targets     []byte   `json:"targets"`
	TrustedRoot []byte   `json:"trusted_root"`
}

// TrustedRoot is a trusted_root.json that Verify accepted. Its field is
// unexported, so Verify is the only way to get one.
type TrustedRoot struct {
	json []byte
}

// JSON returns the verified bytes.
func (r TrustedRoot) JSON() []byte { return r.json }

// ErrUnverified wraps every refusal of Verify.
var ErrUnverified = errors.New("tuf: the metadata did not verify")

const trustedRootTarget = "trusted_root.json"

type envelope struct {
	Signatures []signatureEntry `json:"signatures"`
	Signed     json.RawMessage  `json:"signed"`
}

type signatureEntry struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type commonSigned struct {
	Type        string    `json:"_type"`
	SpecVersion string    `json:"spec_version"`
	Version     int64     `json:"version"`
	Expires     time.Time `json:"expires"`
}

type rootSigned struct {
	commonSigned
	Keys  map[string]*tufKey  `json:"keys"`
	Roles map[string]*tufRole `json:"roles"`
}

type tufKey struct {
	KeyType string `json:"keytype"`
	Scheme  string `json:"scheme"`
	KeyVal  struct {
		Public string `json:"public"`
	} `json:"keyval"`
}

type tufRole struct {
	KeyIDs    []string `json:"keyids"`
	Threshold int      `json:"threshold"`
}

type metaFile struct {
	Version int64             `json:"version"`
	Length  *int64            `json:"length"`
	Hashes  map[string]string `json:"hashes"`
}

type timestampSigned struct {
	commonSigned
	Meta map[string]*metaFile `json:"meta"`
}

type snapshotSigned struct {
	commonSigned
	Meta map[string]*metaFile `json:"meta"`
}

type targetFile struct {
	Length *int64            `json:"length"`
	Hashes map[string]string `json:"hashes"`
}

type targetsSigned struct {
	commonSigned
	Targets map[string]*targetFile `json:"targets"`
}

// Verify checks set against the trusted root at time at: each newer root
// signed by a threshold of the keys of the root before it and of its own,
// then the timestamp, the snapshot version it names, the targets version
// that names, and the length and hashes of trusted_root.json. Only the
// final root, the timestamp, the snapshot and the targets must be unexpired
// at at.
func Verify(trusted []byte, set Set, at time.Time) (TrustedRoot, error) {
	if at.IsZero() {
		return TrustedRoot{}, fmt.Errorf("%w: no reference time", ErrUnverified)
	}

	root, rootEnv, rootCanon, err := parseRoot(trusted)
	if err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: the trusted root: %v", ErrUnverified, err)
	}
	if err := verifyRole(root.Roles["root"], root.Keys, rootEnv.Signatures, rootCanon); err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: the trusted root: %v", ErrUnverified, err)
	}

	for i, rawRoot := range set.Roots {
		next, nextEnv, nextCanon, err := parseRoot(rawRoot)
		if err != nil {
			return TrustedRoot{}, fmt.Errorf("%w: root %d of the set: %v", ErrUnverified, i, err)
		}
		if next.Version != root.Version+1 {
			return TrustedRoot{}, fmt.Errorf("%w: root %d of the set: version %d, want %d", ErrUnverified, i, next.Version, root.Version+1)
		}
		if err := verifyRole(root.Roles["root"], root.Keys, nextEnv.Signatures, nextCanon); err != nil {
			return TrustedRoot{}, fmt.Errorf("%w: root %d of the set (previous threshold): %v", ErrUnverified, i, err)
		}
		if err := verifyRole(next.Roles["root"], next.Keys, nextEnv.Signatures, nextCanon); err != nil {
			return TrustedRoot{}, fmt.Errorf("%w: root %d of the set (own threshold): %v", ErrUnverified, i, err)
		}
		root = next
	}
	if at.After(root.Expires) {
		return TrustedRoot{}, fmt.Errorf("%w: root version %d expired at %s", ErrUnverified, root.Version, root.Expires.UTC().Format(time.RFC3339))
	}

	var ts timestampSigned
	tsEnv, tsCanon, err := parseMetadata(set.Timestamp, "timestamp", &ts)
	if err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: timestamp: %v", ErrUnverified, err)
	}
	if err := verifyRole(root.Roles["timestamp"], root.Keys, tsEnv.Signatures, tsCanon); err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: timestamp: %v", ErrUnverified, err)
	}
	if at.After(ts.Expires) {
		return TrustedRoot{}, fmt.Errorf("%w: timestamp expired at %s", ErrUnverified, ts.Expires.UTC().Format(time.RFC3339))
	}
	snapMeta := ts.Meta["snapshot.json"]
	if snapMeta == nil || snapMeta.Version < 1 {
		return TrustedRoot{}, fmt.Errorf("%w: timestamp lists no valid snapshot.json", ErrUnverified)
	}

	if err := verifyLengthAndHashes(set.Snapshot, snapMeta.Length, snapMeta.Hashes, false); err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: snapshot: %v", ErrUnverified, err)
	}
	var snap snapshotSigned
	snapEnv, snapCanon, err := parseMetadata(set.Snapshot, "snapshot", &snap)
	if err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: snapshot: %v", ErrUnverified, err)
	}
	if err := verifyRole(root.Roles["snapshot"], root.Keys, snapEnv.Signatures, snapCanon); err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: snapshot: %v", ErrUnverified, err)
	}
	if snap.Version != snapMeta.Version {
		return TrustedRoot{}, fmt.Errorf("%w: snapshot version %d, timestamp names %d", ErrUnverified, snap.Version, snapMeta.Version)
	}
	if at.After(snap.Expires) {
		return TrustedRoot{}, fmt.Errorf("%w: snapshot expired at %s", ErrUnverified, snap.Expires.UTC().Format(time.RFC3339))
	}
	targetsMeta := snap.Meta["targets.json"]
	if targetsMeta == nil || targetsMeta.Version < 1 {
		return TrustedRoot{}, fmt.Errorf("%w: snapshot lists no valid targets.json", ErrUnverified)
	}

	if err := verifyLengthAndHashes(set.Targets, targetsMeta.Length, targetsMeta.Hashes, false); err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: targets: %v", ErrUnverified, err)
	}
	var targets targetsSigned
	targetsEnv, targetsCanon, err := parseMetadata(set.Targets, "targets", &targets)
	if err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: targets: %v", ErrUnverified, err)
	}
	if err := verifyRole(root.Roles["targets"], root.Keys, targetsEnv.Signatures, targetsCanon); err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: targets: %v", ErrUnverified, err)
	}
	if targets.Version != targetsMeta.Version {
		return TrustedRoot{}, fmt.Errorf("%w: targets version %d, snapshot names %d", ErrUnverified, targets.Version, targetsMeta.Version)
	}
	if at.After(targets.Expires) {
		return TrustedRoot{}, fmt.Errorf("%w: targets expired at %s", ErrUnverified, targets.Expires.UTC().Format(time.RFC3339))
	}

	target := targets.Targets[trustedRootTarget]
	if target == nil {
		return TrustedRoot{}, fmt.Errorf("%w: targets lists no %s", ErrUnverified, trustedRootTarget)
	}
	if err := verifyLengthAndHashes(set.TrustedRoot, target.Length, target.Hashes, true); err != nil {
		return TrustedRoot{}, fmt.Errorf("%w: %s: %v", ErrUnverified, trustedRootTarget, err)
	}
	return TrustedRoot{json: append([]byte(nil), set.TrustedRoot...)}, nil
}

func parseRoot(raw []byte) (rootSigned, envelope, []byte, error) {
	var root rootSigned
	env, canon, err := parseMetadata(raw, "root", &root)
	if err != nil {
		return rootSigned{}, envelope{}, nil, err
	}
	for _, name := range []string{"root", "timestamp", "snapshot", "targets"} {
		role := root.Roles[name]
		if role == nil || role.Threshold < 1 {
			return rootSigned{}, envelope{}, nil, fmt.Errorf("missing or invalid %s role", name)
		}
	}
	return root, env, canon, nil
}

func parseMetadata(raw []byte, wantType string, dst any) (envelope, []byte, error) {
	var env envelope
	if err := decodeSingleJSON(raw, &env); err != nil {
		return envelope{}, nil, err
	}
	trimmed := bytes.TrimSpace(env.Signed)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return envelope{}, nil, errors.New("signed field is not a JSON object")
	}
	canon, err := canonicalJSON(trimmed)
	if err != nil {
		return envelope{}, nil, fmt.Errorf("canonicalize signed: %w", err)
	}
	if err := decodeSingleJSON(trimmed, dst); err != nil {
		return envelope{}, nil, err
	}
	var common commonSigned
	if err := decodeSingleJSON(trimmed, &common); err != nil {
		return envelope{}, nil, err
	}
	if common.Type != wantType {
		return envelope{}, nil, fmt.Errorf("_type is %q, want %q", common.Type, wantType)
	}
	if !validSpecVersion(common.SpecVersion) {
		return envelope{}, nil, fmt.Errorf("unsupported spec_version %q", common.SpecVersion)
	}
	if common.Version < 1 {
		return envelope{}, nil, fmt.Errorf("invalid version %d", common.Version)
	}
	if common.Expires.IsZero() {
		return envelope{}, nil, errors.New("missing expires")
	}
	return env, canon, nil
}

func decodeSingleJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func validSpecVersion(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "1" {
		return false
	}
	for _, p := range parts[1:] {
		if len(p) == 0 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func verifyRole(role *tufRole, keys map[string]*tufKey, sigs []signatureEntry, payload []byte) error {
	if role == nil || role.Threshold < 1 {
		return errors.New("invalid role threshold")
	}
	allowed := make(map[string]struct{}, len(role.KeyIDs))
	for _, id := range role.KeyIDs {
		allowed[id] = struct{}{}
	}
	verified := make(map[string]struct{}, role.Threshold)
	for _, s := range sigs {
		if s.Sig == "" {
			continue
		}
		if _, ok := allowed[s.KeyID]; !ok {
			continue
		}
		if _, dup := verified[s.KeyID]; dup {
			continue
		}
		k := keys[s.KeyID]
		if k == nil {
			continue
		}
		sigBytes, err := hex.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		if verifySignature(k, payload, sigBytes) {
			verified[s.KeyID] = struct{}{}
		}
	}
	if len(verified) < role.Threshold {
		return fmt.Errorf("got %d valid signatures, need %d", len(verified), role.Threshold)
	}
	return nil
}

func verifySignature(k *tufKey, payload, sig []byte) bool {
	switch k.Scheme {
	case "ecdsa-sha2-nistp256":
		if k.KeyType != "ecdsa" && k.KeyType != "ecdsa-sha2-nistp256" {
			return false
		}
		pub, ok := parseECDSAPublicKey(k.KeyVal.Public, elliptic.P256())
		if !ok {
			return false
		}
		digest := sha256.Sum256(payload)
		return ecdsa.VerifyASN1(pub, digest[:], sig)
	case "ecdsa-sha2-nistp384":
		if k.KeyType != "ecdsa" && k.KeyType != "ecdsa-sha2-nistp384" {
			return false
		}
		pub, ok := parseECDSAPublicKey(k.KeyVal.Public, elliptic.P384())
		if !ok {
			return false
		}
		digest := sha512.Sum384(payload)
		return ecdsa.VerifyASN1(pub, digest[:], sig)
	case "ed25519":
		if k.KeyType != "ed25519" {
			return false
		}
		pub, ok := parseEd25519PublicKey(k.KeyVal.Public)
		if !ok || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(pub, payload, sig)
	default:
		return false
	}
}

func parseECDSAPublicKey(pemText string, wantCurve elliptic.Curve) (*ecdsa.PublicKey, bool) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, false
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, false
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || pub.Curve != wantCurve {
		return nil, false
	}
	return pub, true
}

func parseEd25519PublicKey(raw string) (ed25519.PublicKey, bool) {
	if strings.Contains(raw, "BEGIN PUBLIC KEY") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return nil, false
		}
		pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, false
		}
		pub, ok := pubAny.(ed25519.PublicKey)
		return pub, ok && len(pub) == ed25519.PublicKeySize
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

func verifyLengthAndHashes(data []byte, length *int64, hashes map[string]string, required bool) error {
	if required {
		if length == nil || *length < 0 {
			return errors.New("missing or negative length")
		}
		if len(hashes) == 0 {
			return errors.New("missing hashes")
		}
	}
	if length != nil {
		if *length < 0 || int64(len(data)) != *length {
			return fmt.Errorf("length %d, want %d", len(data), *length)
		}
	}
	for alg, wantHex := range hashes {
		want, err := hex.DecodeString(wantHex)
		if err != nil || len(want) == 0 {
			return fmt.Errorf("invalid %s hash hex", alg)
		}
		var got []byte
		switch alg {
		case "sha256":
			sum := sha256.Sum256(data)
			got = sum[:]
		case "sha384":
			sum := sha512.Sum384(data)
			got = sum[:]
		case "sha512":
			sum := sha512.Sum512(data)
			got = sum[:]
		default:
			return fmt.Errorf("unsupported hash algorithm %q", alg)
		}
		if subtle.ConstantTimeCompare(got, want) != 1 {
			return fmt.Errorf("%s hash mismatch", alg)
		}
	}
	return nil
}

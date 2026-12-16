package pinsig

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"morse/backend/internal/jcs"
)

const podsStatementType = "morse-pods-v1"

func PodsFile(environment string) string {
	return "pods/" + environment + "/pods.json"
}

// why: unlike a routes statement it carries no base: the list only fills the pod slots an image's own routes
// declare, so it cannot widen what the image routes to.
type PodsStatement struct {
	Environment string
	Sequence    uint64
	PinsCommit  string
	Time        time.Time
	File        [sha256.Size]byte
}

func ParsePodsStatement(raw []byte) (PodsStatement, error) {
	fields, err := canonicalFields(raw, "environment", "files", "pins_commit", "sequence", "time", "type")
	if err != nil {
		return PodsStatement{}, err
	}
	var (
		typ, at string
		st      PodsStatement
	)
	for key, into := range map[string]any{"type": &typ, "environment": &st.Environment, "sequence": &st.Sequence, "pins_commit": &st.PinsCommit, "time": &at} {
		if err := json.Unmarshal(fields[key], into); err != nil {
			return PodsStatement{}, fmt.Errorf("%w: %s: %w", ErrStatement, key, err)
		}
	}
	if typ != podsStatementType {
		return PodsStatement{}, fmt.Errorf("%w: type %q is not %s", ErrStatement, typ, podsStatementType)
	}
	if st.Environment == "" {
		return PodsStatement{}, fmt.Errorf("%w: no environment", ErrStatement)
	}
	if err := checkHeader(st.PinsCommit, at, &st.Time); err != nil {
		return PodsStatement{}, err
	}
	path := PodsFile(st.Environment)
	listed, err := exactFields(fields["files"], path)
	if err != nil {
		return PodsStatement{}, fmt.Errorf("%w: files: %w", ErrStatement, err)
	}
	if st.File, err = lowercaseSHA256(listed[path]); err != nil {
		return PodsStatement{}, fmt.Errorf("%w: %s: %w", ErrStatement, path, err)
	}
	return st, nil
}

// why: callers parse the JCS bytes the signer vouched for, never the raw file.
func (s PodsStatement) CheckFile(raw []byte) ([]byte, error) {
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrStatement, PodsFile(s.Environment), err)
	}
	if sha256.Sum256(canonical) != s.File {
		return nil, fmt.Errorf("%w: %s is not the file the statement lists", ErrStatement, PodsFile(s.Environment))
	}
	return canonical, nil
}

// why: as with Verify, the statement must name the commit the signing run built from, and the time returned is the
// certificate's NotBefore.
func VerifyPods(statement, bundle []byte, signer Signer) (PodsStatement, time.Time, error) {
	rec, err := VerifyBundleV2(statement, bundle, signer.Root, signer.Identity, signer.Witnesses)
	if err != nil {
		return PodsStatement{}, time.Time{}, err
	}
	st, err := ParsePodsStatement(statement)
	if err != nil {
		return PodsStatement{}, time.Time{}, err
	}
	if st.PinsCommit != rec.SourceDigest {
		return PodsStatement{}, time.Time{}, fmt.Errorf("%w: pins_commit %s is not the commit the signer built from, %s", ErrStatement, st.PinsCommit, rec.SourceDigest)
	}
	return st, rec.NotBefore, nil
}

// why: a caller holding an active list passes one above its sequence as the floor, so a rollback to a statement no
// newer than it is refused.
func AdmitPods(st PodsStatement, env string, floor uint64, signed, now time.Time, maxAge time.Duration) error {
	if st.Environment != env {
		return fmt.Errorf("%w: statement is for %s, not %s", ErrAdmit, st.Environment, env)
	}
	return admitWindow(st.Sequence, floor, signed, now, maxAge)
}

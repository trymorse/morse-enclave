package pinsig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"morse/backend/internal/jcs"
)

const (
	MorseHostsStatementType = "morse-hosts-pins-v1"
	MorseHostsPinsFile      = "morse_hosts_pins.json"
)

type MorseHostsStatement struct {
	Sequence   uint64
	PinsCommit string
	Time       time.Time
	digest     [sha256.Size]byte
}

func ParseMorseHostsStatement(raw []byte) (MorseHostsStatement, error) {
	fields, err := canonicalFields(raw, "files", "pins_commit", "sequence", "time", "type")
	if err != nil {
		return MorseHostsStatement{}, err
	}
	var (
		typ, at string
		st      MorseHostsStatement
		files   json.RawMessage
	)
	if err := json.Unmarshal(fields["type"], &typ); err != nil {
		return MorseHostsStatement{}, fmt.Errorf("%w: type: %w", ErrStatement, err)
	}
	if err := json.Unmarshal(fields["sequence"], &st.Sequence); err != nil {
		return MorseHostsStatement{}, fmt.Errorf("%w: sequence: %w", ErrStatement, err)
	}
	if err := json.Unmarshal(fields["pins_commit"], &st.PinsCommit); err != nil {
		return MorseHostsStatement{}, fmt.Errorf("%w: pins_commit: %w", ErrStatement, err)
	}
	if err := json.Unmarshal(fields["time"], &at); err != nil {
		return MorseHostsStatement{}, fmt.Errorf("%w: time: %w", ErrStatement, err)
	}
	if err := json.Unmarshal(fields["files"], &files); err != nil {
		return MorseHostsStatement{}, fmt.Errorf("%w: files: %w", ErrStatement, err)
	}
	if typ != MorseHostsStatementType {
		return MorseHostsStatement{}, fmt.Errorf("%w: type %q is not %s", ErrStatement, typ, MorseHostsStatementType)
	}
	if err := checkHeader(st.PinsCommit, at, &st.Time); err != nil {
		return MorseHostsStatement{}, err
	}
	listed, err := exactFields(files, MorseHostsPinsFile)
	if err != nil {
		return MorseHostsStatement{}, fmt.Errorf("%w: files: %w", ErrStatement, err)
	}
	sum, err := lowercaseSHA256(listed[MorseHostsPinsFile])
	if err != nil {
		return MorseHostsStatement{}, fmt.Errorf("%w: %s: %w", ErrStatement, MorseHostsPinsFile, err)
	}
	st.digest = sum
	return st, nil
}

func (s MorseHostsStatement) Digest() string {
	return hex.EncodeToString(s.digest[:])
}

func (s MorseHostsStatement) CheckFile(raw []byte) ([]byte, error) {
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrStatement, MorseHostsPinsFile, err)
	}
	if sha256.Sum256(canonical) != s.digest {
		return nil, fmt.Errorf("%w: %s is not the file the statement lists", ErrStatement, MorseHostsPinsFile)
	}
	return canonical, nil
}

func VerifyMorseHosts(statement, bundle []byte, signer Signer) (MorseHostsStatement, time.Time, error) {
	rec, err := VerifyBundleV2(statement, bundle, signer.Root, signer.Identity, signer.Witnesses)
	if err != nil {
		return MorseHostsStatement{}, time.Time{}, err
	}
	st, err := ParseMorseHostsStatement(statement)
	if err != nil {
		return MorseHostsStatement{}, time.Time{}, err
	}
	if st.PinsCommit != rec.SourceDigest {
		return MorseHostsStatement{}, time.Time{}, fmt.Errorf("%w: pins_commit %s is not the commit the signer built from, %s", ErrStatement, st.PinsCommit, rec.SourceDigest)
	}
	return st, rec.NotBefore, nil
}

func AdmitMorseHosts(st MorseHostsStatement, floor uint64, signed, now time.Time, maxAge time.Duration) error {
	return admitWindow(st.Sequence, floor, signed, now, maxAge)
}

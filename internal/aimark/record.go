package aimark

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

type Source int

const (
	Generated Source = iota
	Edited
)

const iptcSources = "http://cv.iptc.org/newscodes/digitalsourcetype/"

func (s Source) url() string {
	switch s {
	case Generated:
		return iptcSources + "trainedAlgorithmicMedia"
	case Edited:
		return iptcSources + "compositeWithTrainedAlgorithmicMedia"
	}
	panic(fmt.Sprintf("aimark: unknown source %d", int(s)))
}

const (
	hashAlgorithm = "sha256"
	actionsLabel  = "c2pa.actions.v2"
	// why: JUMBF's flags say the box can be asked for by its label and has one.
	requestableLabelled = 0x03
)

var (
	typeStore      = jumbfType("c2pa")
	typeManifest   = jumbfType("c2ma")
	typeAssertions = jumbfType("c2as")
	typeClaim      = jumbfType("c2cl")
	typeSignature  = jumbfType("c2cs")
	typeCBOR       = jumbfType("cbor")
)

func jumbfType(four string) []byte {
	return append([]byte(four), 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71)
}

func box(kind string, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 8+len(body)), uint32(8+len(body)))
	return append(append(out, kind...), body...)
}

func labelled(kind []byte, label string, contents ...[]byte) []byte {
	described := box("jumd", kind, []byte{requestableLabelled}, []byte(label), []byte{0})
	return box("jumb", described, bytes.Join(contents, nil))
}

type hashedURI struct {
	URL  string `cbor:"url"`
	Hash []byte `cbor:"hash"`
}

func refer(label string, assertion []byte) hashedURI {
	sum := sha256.Sum256(assertion[8:])
	return hashedURI{URL: "self#jumbf=c2pa.assertions/" + label, Hash: sum[:]}
}

type generator struct {
	Name string `cbor:"name"`
}

type claim struct {
	InstanceID string      `cbor:"instanceID"`
	Generator  generator   `cbor:"claim_generator_info"`
	Signature  string      `cbor:"signature"`
	Created    []hashedURI `cbor:"created_assertions"`
	Algorithm  string      `cbor:"alg"`
}

type action struct {
	Action string `cbor:"action"`
	Source string `cbor:"digitalSourceType"`
}

type actions struct {
	Actions []action `cbor:"actions"`
}

type binding interface{ label() string }

type span struct {
	Start  int `cbor:"start"`
	Length int `cbor:"length"`
}

type dataHash struct {
	Exclusions []span `cbor:"exclusions"`
	Algorithm  string `cbor:"alg"`
	Hash       []byte `cbor:"hash"`
	Pad        []byte `cbor:"pad"`
}

func (dataHash) label() string { return "c2pa.hash.data" }

type boxMatch struct {
	Offset int    `cbor:"offset"`
	Value  []byte `cbor:"value"`
}

type boxExclusion struct {
	XPath string     `cbor:"xpath"`
	Data  []boxMatch `cbor:"data,omitempty"`
}

type clipHash struct {
	Exclusions []boxExclusion `cbor:"exclusions"`
	Algorithm  string         `cbor:"alg"`
	Hash       []byte         `cbor:"hash"`
}

func (clipHash) label() string { return "c2pa.hash.bmff.v3" }

type names struct{ manifest, instance string }

func newNames() names {
	return names{manifest: "urn:c2pa:" + uuid(), instance: "xmp:iid:" + uuid()}
}

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (s *Signer) record(n names, source Source, bound binding) ([]byte, error) {
	said, err := encoding.Marshal(actions{Actions: []action{{Action: "c2pa.created", Source: source.url()}}})
	if err != nil {
		return nil, err
	}
	hashed, err := encoding.Marshal(bound)
	if err != nil {
		return nil, err
	}
	saidBox := labelled(typeCBOR, actionsLabel, box("cbor", said))
	hashedBox := labelled(typeCBOR, bound.label(), box("cbor", hashed))
	claimed, err := encoding.Marshal(claim{
		InstanceID: n.instance, Generator: generator{Name: claimName}, Algorithm: hashAlgorithm,
		Signature: "self#jumbf=/c2pa/" + n.manifest + "/c2pa.signature",
		Created:   []hashedURI{refer(actionsLabel, saidBox), refer(bound.label(), hashedBox)},
	})
	if err != nil {
		return nil, err
	}
	signature, err := s.sign(claimed)
	if err != nil {
		return nil, err
	}
	return labelled(typeStore, "c2pa", labelled(typeManifest, n.manifest,
		labelled(typeAssertions, "c2pa.assertions", saidBox, hashedBox),
		labelled(typeClaim, "c2pa.claim.v2", box("cbor", claimed)),
		labelled(typeSignature, "c2pa.signature", box("cbor", signature)),
	)), nil
}

// test-kind: Seeded input run for a parser or codec
package aimark_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"math/big"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"morse/backend/internal/aimark"
)

const (
	seed  = 20_270_101
	cases = 400
)

type part struct {
	kind string
	body []byte
}

func walk(b []byte) []part {
	var out []part
	for len(b) >= 8 {
		n, header := int(binary.BigEndian.Uint32(b)), 8
		switch n {
		case 0:
			n = len(b)
		case 1:
			n, header = int(binary.BigEndian.Uint64(b[8:])), 16
		}
		if n < header || n > len(b) {
			return out
		}
		out = append(out, part{string(b[4:8]), b[header:n]})
		b = b[n:]
	}
	return out
}

type node struct {
	hashed []byte
	data   []byte
	kids   map[string]node
}

func open(content []byte) (string, node) {
	parts := walk(content)
	label, _, _ := strings.Cut(string(parts[0].body[17:]), "\x00")
	n := node{hashed: content, kids: map[string]node{}}
	for _, p := range parts[1:] {
		if p.kind == "jumb" {
			name, kid := open(p.body)
			n.kids[name] = kid
			continue
		}
		n.data = p.body
	}
	return label, n
}

type found struct {
	claim, actions map[string]any
	certificate    *x509.Certificate
}

type signature struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected cbor.RawMessage
	Payload     cbor.RawMessage
	Signature   []byte
}

func check(file []byte) (out found, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("unreadable record: %v", p)
		}
	}()
	manifest, err := onlyManifest(file)
	if err != nil {
		return out, err
	}
	claim, said := manifest.kids["c2pa.claim.v2"].data, manifest.kids["c2pa.assertions"].kids
	if out.certificate, err = checkSignature(manifest.kids["c2pa.signature"].data, claim); err != nil {
		return out, err
	}
	if err := checkAssertions(claim, said); err != nil {
		return out, err
	}
	if err := errors.Join(cbor.Unmarshal(claim, &out.claim), cbor.Unmarshal(said["c2pa.actions.v2"].data, &out.actions)); err != nil {
		return out, err
	}
	if data, ok := said["c2pa.hash.data"]; ok {
		return out, checkData(file, data.data)
	}
	return out, checkBoxes(file, said["c2pa.hash.bmff.v3"].data)
}

func onlyManifest(file []byte) (node, error) {
	at := bytes.Index(file, []byte("jumdc2pa"))
	if at < 12 {
		return node{}, errors.New("no record")
	}
	start := at - 12
	length := int(binary.BigEndian.Uint32(file[start:]))
	_, store := open(file[start+8 : start+length])
	if len(store.kids) != 1 {
		return node{}, errors.New("not one manifest")
	}
	var only node
	for _, only = range store.kids {
	}
	return only, nil
}

func checkSignature(box, claim []byte) (*x509.Certificate, error) {
	var tagged cbor.RawTag
	var cose signature
	var header struct {
		Certificate []byte `cbor:"33,keyasint"`
	}
	if err := cbor.Unmarshal(box, &tagged); err != nil {
		return nil, err
	}
	if err := cbor.Unmarshal(tagged.Content, &cose); err != nil {
		return nil, err
	}
	if err := cbor.Unmarshal(cose.Protected, &header); err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(header.Certificate)
	if err != nil {
		return nil, err
	}
	signed, err := cbor.Marshal([]any{"Signature1", cose.Protected, []byte{}, claim})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(signed)
	r, s := new(big.Int).SetBytes(cose.Signature[:32]), new(big.Int).SetBytes(cose.Signature[32:])
	key, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || tagged.Number != 18 || !ecdsa.Verify(key, digest[:], r, s) {
		return nil, errors.New("the signature is wrong")
	}
	return certificate, nil
}

func checkAssertions(claim []byte, said map[string]node) error {
	var listed struct {
		Created []struct {
			URL  string `cbor:"url"`
			Hash []byte `cbor:"hash"`
		} `cbor:"created_assertions"`
	}
	if err := cbor.Unmarshal(claim, &listed); err != nil {
		return err
	}
	if len(listed.Created) != len(said) {
		return errors.New("an assertion is not in the claim")
	}
	for _, ref := range listed.Created {
		label := strings.TrimPrefix(ref.URL, "self#jumbf=c2pa.assertions/")
		if sum := sha256.Sum256(said[label].hashed); !bytes.Equal(sum[:], ref.Hash) {
			return errors.New("an assertion changed: " + label)
		}
	}
	return nil
}

func checkData(file, assertion []byte) error {
	var hashed struct {
		Exclusions []struct{ Start, Length int }
		Hash       []byte
	}
	if err := cbor.Unmarshal(assertion, &hashed); err != nil {
		return err
	}
	left := hashed.Exclusions[0]
	sum := sha256.Sum256(append(bytes.Clone(file[:left.Start]), file[left.Start+left.Length:]...))
	if !bytes.Equal(sum[:], hashed.Hash) {
		return errors.New("the file changed")
	}
	return nil
}

func checkBoxes(file, assertion []byte) error {
	var hashed struct{ Hash []byte }
	if err := cbor.Unmarshal(assertion, &hashed); err != nil {
		return err
	}
	sum := sha256.New()
	at := 0
	for _, p := range walk(file) {
		end := at + 8 + len(p.body)
		if binary.BigEndian.Uint32(file[at:]) == 1 {
			end += 8
		}
		if p.kind != "ftyp" && (p.kind != "uuid" || !bytes.Contains(p.body, []byte("jumdc2pa"))) {
			sum.Write(binary.BigEndian.AppendUint64(nil, uint64(at)))
			sum.Write(file[at:end])
		}
		at = end
	}
	if at != len(file) || !bytes.Equal(sum.Sum(nil), hashed.Hash) {
		return errors.New("the clip changed")
	}
	return nil
}

func randomBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func picture(r *rand.Rand) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, 1+r.IntN(60), 1+r.IntN(60)))
	for range 40 {
		img.Set(r.IntN(60), r.IntN(60), color.NRGBA{uint8(r.Uint32()), uint8(r.Uint32()), uint8(r.Uint32()), uint8(r.Uint32())})
	}
	return img
}

func mp4Box(kind string, body []byte) []byte {
	return append(append(binary.BigEndian.AppendUint32(nil, uint32(8+len(body))), kind...), body...)
}

type track struct {
	wide   bool
	chunks []int
}

func (k track) box(dataAt int) []byte {
	kind, table := "stco", binary.BigEndian.AppendUint32(make([]byte, 4), uint32(len(k.chunks)))
	if k.wide {
		kind = "co64"
	}
	for _, at := range k.chunks {
		if k.wide {
			table = binary.BigEndian.AppendUint64(table, uint64(dataAt+at))
		} else {
			table = binary.BigEndian.AppendUint32(table, uint32(dataAt+at))
		}
	}
	return mp4Box("trak", mp4Box("mdia", mp4Box("minf", mp4Box("stbl", append(mp4Box("stsd", make([]byte, 8)), mp4Box(kind, table)...)))))
}

func anyTracks(r *rand.Rand) []track {
	tracks := make([]track, 1+r.IntN(3))
	for i := range tracks {
		tracks[i].wide = r.IntN(2) == 0
		for range r.IntN(5) {
			tracks[i].chunks = append(tracks[i].chunks, r.IntN(48))
		}
	}
	return tracks
}

func padding(r *rand.Rand, most int) []byte {
	var out []byte
	for range r.IntN(most + 1) {
		out = append(out, mp4Box([]string{"free", "skip", "wide", "udta", "uuid"}[r.IntN(5)], randomBytes(r, 16+r.IntN(90)))...)
	}
	return out
}

func clip(r *rand.Rand) []byte {
	tracks, data := anyTracks(r), randomBytes(r, 64+r.IntN(4000))
	movieFirst := r.IntN(2) == 0
	before, between, after := padding(r, 2), padding(r, 1), []byte(nil)
	header, media := 8, mp4Box("mdat", data)
	switch kind := r.IntN(3); {
	case kind == 0 && movieFirst:
		media = append([]byte("\x00\x00\x00\x00mdat"), data...)
	case kind == 1:
		header = 16
		media = append(binary.BigEndian.AppendUint64([]byte("\x00\x00\x00\x01mdat"), uint64(16+len(data))), data...)
		after = padding(r, 1)
	}
	movie := func(dataAt int) []byte {
		traks := mp4Box("mvhd", make([]byte, 100))
		for _, k := range tracks {
			traks = append(traks, k.box(dataAt)...)
		}
		return mp4Box("moov", traks)
	}
	head := append(mp4Box("ftyp", []byte("isom\x00\x00\x02\x00isommp42")), before...)
	if movieFirst {
		at := len(head) + len(movie(0)) + len(between) + header
		return bytes.Join([][]byte{head, movie(at), between, media, after}, nil)
	}
	return bytes.Join([][]byte{head, media, between, movie(len(head) + header), after}, nil)
}

func chunks(file []byte) [][]byte {
	var out [][]byte
	var into func(b []byte)
	into = func(b []byte) {
		for _, p := range walk(b) {
			switch p.kind {
			case "moov", "trak", "mdia", "minf", "stbl":
				into(p.body)
			case "stco":
				for e := p.body[8:]; len(e) > 0; e = e[4:] {
					at := binary.BigEndian.Uint32(e)
					out = append(out, file[at:at+16])
				}
			case "co64":
				for e := p.body[8:]; len(e) > 0; e = e[8:] {
					at := binary.BigEndian.Uint64(e)
					out = append(out, file[at:at+16])
				}
			}
		}
	}
	into(file)
	return out
}

func send(t *testing.T, s *aimark.Signer, in []byte) (out []byte, marked bool, why error) {
	t.Helper()
	first := bytes.NewReader(in)
	switch read := s.Clip(first).(type) {
	case aimark.Marked:
		var w bytes.Buffer
		if err := read.WriteFrom(&w, bytes.NewReader(in)); err != nil {
			t.Fatal(err)
		}
		if int64(w.Len()) != read.Size() {
			t.Fatalf("promised %d bytes and wrote %d", read.Size(), w.Len())
		}
		return w.Bytes(), true, nil
	case aimark.Resume:
		rest, _ := io.ReadAll(first)
		return append(bytes.Clone(read.Head), rest...), false, read.Why
	case aimark.Reread:
		return in, false, read.Why
	}
	t.Fatal("a reading of no kind")
	return nil, false, nil
}

type sample struct {
	name string
	in   []byte
	mark func(t *testing.T, s *aimark.Signer) []byte
	same func(out []byte) bool
	from string
}

const generated, edited = "trainedAlgorithmicMedia", "compositeWithTrainedAlgorithmicMedia"

func still(t *testing.T, r *rand.Rand, name string, in []byte, same func([]byte) bool) sample {
	t.Helper()
	source, from := aimark.Generated, generated
	if r.IntN(2) == 0 {
		source, from = aimark.Edited, edited
	}
	return sample{name, in, func(t *testing.T, s *aimark.Signer) []byte {
		out, err := s.Image(in, source)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}, same, from}
}

func samePixels(t *testing.T, in []byte) func([]byte) bool {
	t.Helper()
	want, _, err := image.Decode(bytes.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	return func(out []byte) bool {
		got, _, err := image.Decode(bytes.NewReader(out))
		return err == nil && reflect.DeepEqual(got, want)
	}
}

func anyPNG(t *testing.T, r *rand.Rand) sample {
	t.Helper()
	var raw bytes.Buffer
	if err := png.Encode(&raw, picture(r)); err != nil {
		t.Fatal(err)
	}
	return still(t, r, "png", raw.Bytes(), samePixels(t, raw.Bytes()))
}

func anyJPEG(t *testing.T, r *rand.Rand) sample {
	t.Helper()
	var raw bytes.Buffer
	if err := jpeg.Encode(&raw, picture(r), &jpeg.Options{Quality: 1 + r.IntN(100)}); err != nil {
		t.Fatal(err)
	}
	in := raw.Bytes()
	if r.IntN(2) == 0 {
		in = append([]byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"), in[2:]...)
	}
	return still(t, r, "jpeg", in, samePixels(t, in))
}

func anyWebP(t *testing.T, r *rand.Rand) sample {
	t.Helper()
	body := []byte("WEBP")
	for _, kind := range []string{"VP8X", "VP8L"} {
		n := 2 * (5 + r.IntN(3000))
		body = append(binary.LittleEndian.AppendUint32(append(body, kind...), uint32(n)), randomBytes(r, n)...)
	}
	in := append(binary.LittleEndian.AppendUint32([]byte("RIFF"), uint32(len(body))), body...)
	return still(t, r, "webp", in, func(out []byte) bool {
		return bytes.Equal(out[8:len(in)], in[8:]) && int(binary.LittleEndian.Uint32(out[4:])) == len(out)-8 && string(out[len(in):len(in)+4]) == "C2PA"
	})
}

func anySpeech(t *testing.T, r *rand.Rand) sample {
	t.Helper()
	sound := append([]byte{0xff, 0xf3, 0x84, 0xc4}, randomBytes(r, r.IntN(5000))...)
	in := sound
	if r.IntN(2) == 0 {
		n := 1 + r.IntN(300)
		in = bytes.Join([][]byte{{'I', 'D', '3', 4, 0, 0, 0, 0, byte(n >> 7), byte(n & 0x7f)}, bytes.Repeat([]byte{'e'}, n), sound}, nil)
	}
	return sample{"mp3", in, func(t *testing.T, s *aimark.Signer) []byte {
		out, err := s.Speech(in)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}, func(out []byte) bool {
		size := 10 + int(out[6])<<21 + int(out[7])<<14 + int(out[8])<<7 + int(out[9])
		return string(out[:3]) == "ID3" && bytes.Equal(out[size:], sound)
	}, generated}
}

func anyClip(t *testing.T, r *rand.Rand) sample {
	t.Helper()
	in := clip(r)
	return sample{"mp4", in, func(t *testing.T, s *aimark.Signer) []byte {
		out, marked, why := send(t, s, in)
		if !marked {
			t.Fatalf("left unmarked: %v", why)
		}
		return out
	}, func(out []byte) bool { return reflect.DeepEqual(chunks(out), chunks(in)) }, generated}
}

func anyFile(t *testing.T, r *rand.Rand, i int) sample {
	t.Helper()
	kinds := []func(*testing.T, *rand.Rand) sample{anyPNG, anyJPEG, anyWebP, anySpeech, anyClip}
	return kinds[i%len(kinds)](t, r)
}

func signer(t *testing.T) *aimark.Signer {
	t.Helper()
	s, err := aimark.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAMarkedFileShowsAndPlaysTheSameAndItsRecordHoldsUntilAByteChanges(t *testing.T) {
	r := rand.New(rand.NewPCG(seed, 1))
	s := signer(t)
	for i := range cases {
		f := anyFile(t, r, i)
		out := f.mark(t, s)
		if _, err := check(out); err != nil {
			t.Fatalf("case %d, %s: %v", i, f.name, err)
		}
		if !f.same(out) {
			t.Fatalf("case %d: marking changed what the %s shows or plays", i, f.name)
		}
		renamed := bytes.Replace(out, []byte("dname\x65Morse"), []byte("dname\x65Horse"), 1)
		if _, err := check(renamed); err == nil || bytes.Equal(renamed, out) {
			t.Fatalf("case %d, %s: the record names another maker and still holds", i, f.name)
		}
		at := len(out) - len(f.in) + r.IntN(len(f.in))
		switch f.name {
		case "webp":
			at = 12 + r.IntN(len(f.in)-12)
		case "mp4":
			at = len(out) - 1 - r.IntN(len(f.in)-24)
		case "jpeg", "png":
			at = max(at, bytes.Index(out, []byte("jumdc2pa"))+len(out)-len(f.in))
		case "mp3":
			at = len(out) - 1 - r.IntN(4)
		}
		out[at] ^= 1 << r.IntN(8)
		if _, err := check(out); err == nil {
			t.Fatalf("case %d, %s: byte %d changed and the record still holds", i, f.name, at)
		}
	}
}

func saysOnlyMorseAndAI(got found, from string) error {
	want := map[string]any{"actions": []any{map[any]any{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/" + from}}}
	if !reflect.DeepEqual(got.actions, want) {
		return fmt.Errorf("actions %v, want %v", got.actions, want)
	}
	for _, field := range []string{"instanceID", "signature", "created_assertions"} {
		delete(got.claim, field)
	}
	if want := map[string]any{"alg": "sha256", "claim_generator_info": map[any]any{"name": "Morse"}}; !reflect.DeepEqual(got.claim, want) {
		return fmt.Errorf("the claim also says %v", got.claim)
	}
	c := got.certificate
	if c.Subject.String() != "CN=Morse AI content,O=Morse" || c.Issuer.String() != "CN=Morse AI content issuer,O=Morse" || c.NotBefore.Format("2006-01-02") != "2026-01-01" {
		return fmt.Errorf("the certificate names %s from %s, since %s", c.Subject, c.Issuer, c.NotBefore)
	}
	return nil
}

func TestTheRecordSaysMorseAndAIAndNothingElse(t *testing.T) {
	r := rand.New(rand.NewPCG(seed, 2))
	signers := []*aimark.Signer{signer(t), signer(t)}
	named := map[string]bool{}
	for i := range cases {
		f := anyFile(t, r, i)
		got, err := check(f.mark(t, signers[i%2]))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := got.claim["instanceID"].(string)
		if named[id] || !strings.HasPrefix(id, "xmp:iid:") {
			t.Fatalf("case %d: the instance %q is not new", i, id)
		}
		named[id] = true
		if err := saysOnlyMorseAndAI(got, f.from); err != nil {
			t.Fatalf("case %d, %s: %v", i, f.name, err)
		}
	}
}

func TestAClipItsMakerSignedIsSentByteForByte(t *testing.T) {
	r := rand.New(rand.NewPCG(seed, 3))
	s, maker := signer(t), signer(t)
	for i := range cases {
		in, _, _ := send(t, maker, clip(r))
		if r.IntN(2) == 0 {
			parts := walk(in)
			in = bytes.Join([][]byte{mp4Box("ftyp", parts[0].body), mp4Box("mdat", randomBytes(r, 100)), mp4Box("uuid", parts[1].body)}, nil)
		}
		out, marked, why := send(t, s, in)
		if marked || !errors.Is(why, aimark.ErrSigned) || !bytes.Equal(out, in) {
			t.Fatalf("case %d: a maker's signed clip came back changed or marked again: %v", i, why)
		}
	}
}

func TestAClipThatCannotBeReadIsSentByteForByte(t *testing.T) {
	r := rand.New(rand.NewPCG(seed, 5))
	s := signer(t)
	for i := range cases {
		in := clip(r)
		for range 1 + r.IntN(4) {
			in[r.IntN(len(in))] = byte(r.Uint32())
		}
		in = in[:r.IntN(len(in)+1)]
		out, marked, why := send(t, s, in)
		if !marked && (why == nil || !bytes.Equal(out, in)) {
			t.Fatalf("case %d: a clip left unmarked came back changed: %v", i, why)
		}
	}
}

func TestSpeechItsMakerSignedComesBackByteForByteAndOtherBytesAreRefused(t *testing.T) {
	r := rand.New(rand.NewPCG(seed, 4))
	s, maker := signer(t), signer(t)
	for range cases {
		in, err := maker.Speech(append([]byte{0xff, 0xfb}, randomBytes(r, r.IntN(900))...))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := s.Speech(in); err != nil || !bytes.Equal(out, in) {
			t.Fatalf("signed speech changed: %v", err)
		}
		junk := randomBytes(r, r.IntN(60))
		if r.IntN(2) == 0 {
			junk = append([]byte("ID3\x04\x00"), junk...)
		}
		if _, err := s.Speech(junk); err != nil && !errors.Is(err, aimark.ErrUnmarkable) {
			t.Fatal(err)
		}
		if _, err := s.Image(junk, aimark.Generated); !errors.Is(err, aimark.ErrUnmarkable) {
			t.Fatalf("junk was marked as a picture: %v", err)
		}
	}
}

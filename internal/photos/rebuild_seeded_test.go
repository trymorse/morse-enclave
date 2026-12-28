package photos_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"morse/backend/internal/clip"
	"morse/backend/internal/photos"
)

const rebuildSeeds = 400

type sentPhoto struct {
	name   string
	inline string
	copy   photos.Copy
}

var mediaNames = map[photos.MediaType]string{photos.PNG: "image/png", photos.JPEG: "image/jpeg", photos.WebP: "image/webp", photos.GIF: "image/gif"}

func pickPhoto(t *testing.T, rng *rand.Rand) sentPhoto {
	t.Helper()
	sizes := []int{0, 1, 2, 3, rng.IntN(4000), photos.Step - 5, photos.Step - 4, rng.IntN(3 * photos.Step)}
	raw := make([]byte, sizes[rng.IntN(len(sizes))])
	for i := range raw {
		raw[i] = byte(rng.Uint32())
	}
	media := photos.MediaType(1 + rng.IntN(4))
	id, key := photos.NewID(), clip.NewKey()
	sealed, err := photos.Seal(key, id, photos.Picture{Media: media, Bytes: raw})
	if err != nil {
		t.Fatal(err)
	}
	return sentPhoto{name: photos.Name(id, key), inline: "data:" + mediaNames[media] + ";base64," + base64.StdEncoding.EncodeToString(raw), copy: sealed}
}

var texts = []string{
	`plain words`, `a quote \" and a slash \\`, `\\\"`, `morse-photo:`, `{\"image_url\":{\"url\":\"morse-photo:x\"}}`, `\u006d emoji 🙂`, ``, `]},{[`,
}

func spaces(rng *rand.Rand) string { return []string{"", "", " ", "\n\t"}[rng.IntN(4)] }

// why: the body is written twice, by hand, once with each photo's name and once with its data URL, so the expected bytes
// never come from the code under test.
type twoBodies struct{ named, inline strings.Builder }

func (b *twoBodies) both(s string) {
	b.named.WriteString(s)
	b.inline.WriteString(s)
}

func (b *twoBodies) photo(p sentPhoto) {
	b.named.WriteString(p.name)
	b.inline.WriteString(p.inline)
}

func (b *twoBodies) part(rng *rand.Rand, held []sentPhoto) {
	sp := func() string { return spaces(rng) }
	switch rng.IntN(4) {
	case 0:
		b.both(`{"type":"text",` + sp() + `"text":"` + texts[rng.IntN(len(texts))] + `"}`)
	case 1:
		b.both(`{"type":"image_url","image_url":{"detail":"low","url":"https://example.com/a.png"}}`)
	default:
		b.both(`{"type":"image_url",` + sp() + `"image_url"` + sp() + `:` + sp() + `{` + []string{"", `"detail":"auto",`, `"x":[{"a":"b"},1],`}[rng.IntN(3)] + `"url"` + sp() + `:` + sp() + `"`)
		b.photo(held[rng.IntN(len(held))])
		b.both(`"` + sp() + []string{"", `,"detail":"high"`}[rng.IntN(2)] + `}}`)
	}
}

func bodiesOf(rng *rand.Rand, held []sentPhoto) (named, inline []byte) {
	var b twoBodies
	b.both(`{"model":"m",` + spaces(rng) + `"messages":[`)
	for turn := range 1 + rng.IntN(4) {
		if turn > 0 {
			b.both(",")
		}
		b.both(`{"role":"user","content":[`)
		for part := range 1 + rng.IntN(4) {
			if part > 0 {
				b.both("," + spaces(rng))
			}
			b.part(rng, held)
		}
		b.both(`]}`)
	}
	b.both(`],"temperature":0.7,"stream":true}` + spaces(rng))
	return []byte(b.named.String()), []byte(b.inline.String())
}

func copiesOf(held []sentPhoto) []photos.Copy {
	var out []photos.Copy
	for _, p := range held {
		out = append(out, p.copy)
	}
	return out
}

func expectedBudget(copies []photos.Copy) int {
	const (
		salt       = 32
		step       = 64 << 10
		sealedStep = step + 16
		maxSteps   = 16
		front      = 5
		maxPrefix  = len("data:image/jpeg;base64,")
	)
	total := 0
	for _, c := range copies {
		body := len(c.Sealed) - salt
		if body <= 0 || body%sealedStep != 0 {
			continue
		}
		steps := body / sealedStep
		if steps < 1 || steps > maxSteps {
			continue
		}
		plain := steps*step - front
		total += maxPrefix + ((plain+2)/3)*4
	}
	return total
}

func TestARebuiltBodyIsTheInlineBodyByteForByteAndNeverOverTheCap(t *testing.T) {
	t.Parallel()
	t.Log("intent: the approved plan's rules that a rebuilt request equals today's byte for byte, and that its size never passes today's cap or its copies' expansion budget")
	inBudgetCount, overBudgetCount := 0, 0
	for seed := range uint64(rebuildSeeds) {
		rng := rand.New(rand.NewPCG(seed, 0x70686f746f))
		held := make([]sentPhoto, 1+rng.IntN(4))
		for i := range held {
			held[i] = pickPhoto(t, rng)
		}
		named, inline := bodiesOf(rng, held)
		sent := bytes.Clone(named)
		copies := copiesOf(held)
		budget := expectedBudget(copies)
		got, err := photos.Rebuild(named, copies, len(inline))
		if len(inline) <= len(named)+budget {
			inBudgetCount++
			if err != nil || !bytes.Equal(got, inline) {
				t.Fatalf("seed %d at a cap of the inline body's own %d bytes (budget %d): %v, equal %v", seed, len(inline), budget, err, bytes.Equal(got, inline))
			}
		} else {
			overBudgetCount++
			if !errors.Is(err, photos.ErrExpanded) || got != nil {
				t.Fatalf("seed %d over copies budget (%d > %d + %d): %d bytes and %v, want ErrExpanded", seed, len(inline), len(named), budget, len(got), err)
			}
		}
		if !bytes.Equal(named, sent) {
			t.Fatalf("seed %d: the rebuild wrote into the body it was given", seed)
		}
		if bytes.Equal(named, inline) {
			continue
		}
		if got, err := photos.Rebuild(named, copies, len(inline)-1); !errors.Is(err, photos.ErrTooBig) || got != nil {
			t.Fatalf("seed %d one byte under the inline body: %d bytes and %v, want ErrTooBig", seed, len(got), err)
		}
	}
	if inBudgetCount == 0 || overBudgetCount == 0 {
		t.Fatalf("expected both in-budget (%d) and over-budget (%d) cases across %d seeds", inBudgetCount, overBudgetCount, rebuildSeeds)
	}
}

func sealFixture(t *testing.T, media photos.MediaType, raw []byte) (string, photos.Copy) {
	t.Helper()
	id, key := photos.NewID(), clip.NewKey()
	c, err := photos.Seal(key, id, photos.Picture{Media: media, Bytes: raw})
	if err != nil {
		t.Fatal(err)
	}
	return photos.Name(id, key), c
}

func assertRebuildErr(t *testing.T, label string, body []byte, copies []photos.Copy, limit int, want error) {
	t.Helper()
	if got, err := photos.Rebuild(body, copies, limit); !errors.Is(err, want) || got != nil {
		t.Fatalf("%s: %d bytes and %v, want %v", label, len(got), err, want)
	}
}

func TestRebuildNeverExpandsPastItsCopiesBudget(t *testing.T) {
	t.Parallel()
	t.Log("intent: rebuilt body size stays within min(limit, len(body)+copiesURLBudget(copies)) so repeating a photo cannot amplify enclave memory")
	const limit = 32 << 20
	ref, oneStep := sealFixture(t, photos.PNG, bytes.Repeat([]byte{0x42}, photos.Step-5))
	single := messageNaming(ref)
	if got, err := photos.Rebuild(single, []photos.Copy{oneStep}, limit); err != nil || len(got) > len(single)+expectedBudget([]photos.Copy{oneStep}) {
		t.Fatalf("single reference: %d bytes, %v", len(got), err)
	}
	for _, repeats := range []int{2, 383} {
		assertRebuildErr(t, fmt.Sprintf("%d repeats within 32 MiB", repeats), messageNaming(slices.Repeat([]string{ref}, repeats)...), []photos.Copy{oneStep}, limit, photos.ErrExpanded)
	}
	assertRebuildErr(t, "384 repeats over 32 MiB", messageNaming(slices.Repeat([]string{ref}, 384)...), []photos.Copy{oneStep}, limit, photos.ErrTooBig)
	assertBudgetBoundaries(t, ref, oneStep)
}

func assertBudgetBoundaries(t *testing.T, ref string, oneStep photos.Copy) {
	t.Helper()
	jName, jpegCopy := sealFixture(t, photos.JPEG, make([]byte, 43_752))
	pName, pngCopy := sealFixture(t, photos.PNG, make([]byte, 43_752))
	pair := []photos.Copy{jpegCopy, pngCopy}
	atBudget := messageNaming(pName, pName, pName)
	if got, err := photos.Rebuild(atBudget, pair, 1<<30); err != nil || len(got) != len(atBudget)+expectedBudget(pair) {
		t.Fatalf("exact boundary: %d bytes (want %d), err %v", len(got), len(atBudget)+expectedBudget(pair), err)
	}
	overByOne := messageNaming(jName, pName, pName)
	assertRebuildErr(t, "one byte over budget", overByOne, pair, 1<<30, photos.ErrExpanded)
	withInvalid := []photos.Copy{jpegCopy, pngCopy, {ID: photos.NewID(), Sealed: make([]byte, 10<<20)}, {ID: photos.NewID()}}
	assertRebuildErr(t, "invalid copies add zero budget", overByOne, withInvalid, 1<<30, photos.ErrExpanded)

	tinyName, tinyCopy := sealFixture(t, photos.PNG, nil)
	pairShrink := []photos.Copy{oneStep, tinyCopy}
	shrunk := messageNaming(append([]string{ref, ref, ref}, slices.Repeat([]string{tinyName}, 1245)...)...)
	if got, err := photos.Rebuild(shrunk, pairShrink, 1<<30); err != nil || len(got) > len(shrunk)+expectedBudget(pairShrink) {
		t.Fatalf("shrinking spans back inside budget: %d bytes, %v", len(got), err)
	}
	stillOver := messageNaming(append([]string{ref, ref, ref}, slices.Repeat([]string{tinyName}, 1244)...)...)
	assertRebuildErr(t, "shrinking spans still over budget", stillOver, pairShrink, 1<<30, photos.ErrExpanded)
}

const base64StdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

type propertyPhoto struct {
	name  string
	media photos.MediaType
	raw   []byte
	copy  photos.Copy
}

func (p propertyPhoto) inlineLen(enc *base64.Encoding) int {
	return len("data:") + len(mediaNames[p.media]) + len(";base64,") + enc.EncodedLen(len(p.raw))
}

func (p propertyPhoto) appendInline(dst []byte, enc *base64.Encoding) []byte {
	dst = append(dst, "data:"...)
	dst = append(dst, mediaNames[p.media]...)
	dst = append(dst, ";base64,"...)
	return enc.AppendEncode(dst, p.raw)
}

func pickPropertyPhoto(t *testing.T, rng *rand.Rand) propertyPhoto {
	t.Helper()
	sizes := []int{0, 1, 2, 3, 64, 4096, photos.Step - 5, photos.Step - 4, 2*photos.Step - 5, photos.MaxPlain - 5}
	raw := make([]byte, sizes[rng.IntN(len(sizes))])
	for i := range raw {
		raw[i] = byte(rng.Uint32())
	}
	media := photos.MediaType(1 + rng.IntN(4))
	id, key := photos.NewID(), clip.NewKey()
	sealed, err := photos.Seal(key, id, photos.Picture{Media: media, Bytes: raw})
	if err != nil {
		t.Fatal(err)
	}
	return propertyPhoto{name: photos.Name(id, key), media: media, raw: raw, copy: sealed}
}

const (
	repeatBodyHead = `{"messages":[{"role":"user","content":[`
	repeatBodyOpen = `{"type":"image_url","image_url":{"url":"`
	repeatBodyShut = `"}}`
	repeatBodyTail = `]}]}`
)

func propertyCaseOf(rng *rand.Rand, held []propertyPhoto, enc *base64.Encoding) (named []byte, picks []int, inlineLen int) {
	picks = make([]int, 1+rng.IntN(10))
	namedLen := len(repeatBodyHead) + len(repeatBodyTail) + len(picks)*(len(repeatBodyOpen)+len(repeatBodyShut)) + len(picks) - 1
	inlineLen = namedLen
	for i := range picks {
		picks[i] = rng.IntN(len(held))
		namedLen += len(held[picks[i]].name)
		inlineLen += held[picks[i]].inlineLen(enc)
	}
	named = make([]byte, 0, namedLen)
	named = append(named, repeatBodyHead...)
	for i, p := range picks {
		if i > 0 {
			named = append(named, ',')
		}
		named = append(named, repeatBodyOpen...)
		named = append(named, held[p].name...)
		named = append(named, repeatBodyShut...)
	}
	return append(named, repeatBodyTail...), picks, inlineLen
}

func inlineBodyOf(held []propertyPhoto, picks []int, inlineLen int, enc *base64.Encoding) []byte {
	inline := make([]byte, 0, inlineLen)
	inline = append(inline, repeatBodyHead...)
	for i, p := range picks {
		if i > 0 {
			inline = append(inline, ',')
		}
		inline = append(inline, repeatBodyOpen...)
		inline = held[p].appendInline(inline, enc)
		inline = append(inline, repeatBodyShut...)
	}
	return append(inline, repeatBodyTail...)
}

func validSealedBytes(copies []photos.Copy) int {
	total := 0
	for _, c := range copies {
		if photos.OnStep(int64(len(c.Sealed))) {
			total += len(c.Sealed)
		}
	}
	return total
}

type ceilingCase struct {
	seed      uint64
	named     []byte
	inline    []byte
	inlineLen int
	copies    []photos.Copy
}

func checkCeilingCase(t *testing.T, c ceilingCase) {
	t.Helper()
	budget, validSealed := expectedBudget(c.copies), validSealedBytes(c.copies)
	for _, lim := range []int{c.inlineLen - 1, c.inlineLen, len(c.named) + budget, 1 << 30} {
		got, err := photos.Rebuild(c.named, c.copies, lim)
		switch {
		case c.inlineLen > lim:
			if !errors.Is(err, photos.ErrTooBig) || got != nil {
				t.Fatalf("seed %d lim %d (inline %d): %d bytes and %v, want ErrTooBig", c.seed, lim, c.inlineLen, len(got), err)
			}
		case c.inlineLen > len(c.named)+budget:
			if !errors.Is(err, photos.ErrExpanded) || got != nil {
				t.Fatalf("seed %d lim %d (inline %d > %d+%d): %d bytes and %v, want ErrExpanded", c.seed, lim, c.inlineLen, len(c.named), budget, len(got), err)
			}
		case err != nil || !bytes.Equal(got, c.inline):
			t.Fatalf("seed %d lim %d: %v, equal %v", c.seed, lim, err, bytes.Equal(got, c.inline))
		case len(got) > lim || len(got) > len(c.named)+budget:
			t.Fatalf("seed %d lim %d: rebuilt %d exceeds min(%d, %d+%d)", c.seed, lim, len(got), lim, len(c.named), budget)
		case len(got) > len(c.named) && 100*(len(got)-len(c.named)) > 134*validSealed:
			t.Fatalf("seed %d: growth %d exceeds 1.34x of %d valid sealed bytes", c.seed, len(got)-len(c.named), validSealed)
		}
	}
}

func checkCeilingSeed(t *testing.T, seed uint64, enc *base64.Encoding) {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed+1, 0x6361705f62756467))
	held := make([]propertyPhoto, 1+rng.IntN(4))
	copies := make([]photos.Copy, len(held))
	for i := range held {
		held[i] = pickPropertyPhoto(t, rng)
		copies[i] = held[i].copy
	}
	named, picks, inlineLen := propertyCaseOf(rng, held, enc)
	if rng.IntN(2) == 0 {
		copies = append(copies, photos.Copy{ID: photos.NewID(), Sealed: make([]byte, 1+rng.IntN(4096))})
	}
	var inline []byte
	if inlineLen <= len(named)+expectedBudget(copies) {
		inline = inlineBodyOf(held, picks, inlineLen, enc)
		if len(inline) != inlineLen {
			t.Fatalf("seed %d: inline len %d, want %d", seed, len(inline), inlineLen)
		}
	}
	checkCeilingCase(t, ceilingCase{seed: seed, named: named, inline: inline, inlineLen: inlineLen, copies: copies})
}

func TestRebuildExpansionCeilingProperty(t *testing.T) {
	t.Parallel()
	t.Log("intent: property check that for every generated body, copies list and limit, Rebuild never exceeds min(limit, len(body)+copiesURLBudget(copies)) or 1.34x valid sealed bytes")
	const (
		seeds      = 500
		maxWorkers = 4
	)
	workers := min(seeds, max(1, runtime.GOMAXPROCS(0)), maxWorkers)
	var next atomic.Uint64
	for w := range workers {
		t.Run(fmt.Sprintf("worker_%d", w), func(t *testing.T) {
			t.Parallel()
			enc := base64.NewEncoding(base64StdAlphabet)
			for {
				seed := next.Add(1) - 1
				if seed >= seeds {
					return
				}
				checkCeilingSeed(t, seed, enc)
			}
		})
	}
}

func messageNaming(names ...string) []byte {
	var parts []string
	for _, n := range names {
		parts = append(parts, `{"type":"image_url","image_url":{"url":"`+n+`"}}`)
	}
	return []byte(`{"messages":[{"role":"user","content":[` + strings.Join(parts, ",") + `]}]}`)
}

func sealedRun(t *testing.T, fill byte) (photos.ID, clip.Key, []byte) {
	t.Helper()
	id, key := photos.NewID(), clip.NewKey()
	c, err := photos.Seal(key, id, photos.Picture{Media: photos.JPEG, Bytes: bytes.Repeat([]byte{fill}, 70_000)})
	if err != nil {
		t.Fatal(err)
	}
	return id, key, c.Sealed
}

func TestACopyOpensOnlyWithItsOwnKeyAndID(t *testing.T) {
	t.Parallel()
	t.Log("intent: the approved plan's rule that a copy opens only with its own key and id, checked for every pairing of 4 ids, 4 keys and 4 copies")
	const n = 4
	ids, keys, copies := [n]photos.ID{}, [n]clip.Key{}, [n][]byte{}
	for i := range n {
		ids[i], keys[i], copies[i] = sealedRun(t, byte(i+1))
	}
	for pairing := range n * n * n {
		id, key, sealed := pairing%n, pairing/n%n, pairing/n/n
		_, err := photos.Rebuild(messageNaming(photos.Name(ids[id], keys[key])), []photos.Copy{{ID: ids[id], Sealed: copies[sealed]}}, 1<<30)
		var want error
		if id != key || key != sealed {
			want = photos.ErrGone
		}
		if !errors.Is(err, want) {
			t.Errorf("id %d, key %d, copy %d: %v, want %v", id, key, sealed, err, want)
		}
	}
}

func TestADamagedCopyDoesNotOpen(t *testing.T) {
	t.Parallel()
	t.Log("intent: the approved plan refuses a message whose copy does not open, checked for every 4 KiB cut and 200 seeded bit flips of one")
	rng := rand.New(rand.NewPCG(1, 2))
	id, key, whole := sealedRun(t, 1)
	damaged := map[string][]byte{"nothing": nil, "a longer copy": append(bytes.Clone(whole), 0)}
	for cut := range len(whole) / 4096 {
		damaged[fmt.Sprintf("the first %d bytes", cut*4096)] = whole[:cut*4096]
	}
	for range 200 {
		at, bit := rng.IntN(len(whole)), byte(1)<<rng.IntN(8)
		flipped := bytes.Clone(whole)
		flipped[at] ^= bit
		damaged[fmt.Sprintf("bit %d of byte %d flipped", bit, at)] = flipped
	}
	for name, sealed := range damaged {
		if _, err := photos.Open(key, photos.Copy{ID: id, Sealed: sealed}); !errors.Is(err, photos.ErrGone) {
			t.Errorf("%s: %v, want ErrGone", name, err)
		}
	}
}

func TestANameThatIsNotOneWholeIDAndKeyIsRefusedAndOtherPlacesAreLeftAlone(t *testing.T) {
	t.Parallel()
	t.Log("intent: the plan's sealed photos_gone refusal covers a name that reads wrong, and only an image_url's url names a photo, so a person may write the words in a message")
	id, key := photos.NewID(), clip.NewKey()
	good := photos.Name(id, key)
	sealed, err := photos.Seal(key, id, photos.Picture{Media: photos.PNG, Bytes: []byte("a picture")})
	if err != nil {
		t.Fatal(err)
	}
	copies := []photos.Copy{sealed}
	last := map[bool]string{true: "B", false: "A"}[strings.HasSuffix(good, "A")]
	for _, bad := range []string{photos.Scheme, photos.Scheme + id.Encode(), good + "A", good[:len(good)-1], strings.Replace(good, id.Encode(), strings.ToUpper(id.Encode()), 1), strings.Replace(good, ".", "/", 1), good + " ", good[:len(good)-1] + last + "=", good + `\n`, photos.Name(photos.NewID(), key)} {
		if _, err := photos.Rebuild(messageNaming(good, bad), copies, 1<<30); !errors.Is(err, photos.ErrGone) {
			t.Errorf("%q: %v, want ErrGone", strings.ReplaceAll(bad, good, "<good>"), err)
		}
	}
	for _, body := range []string{
		`{"messages":[{"content":"` + good + `"}]}`,
		`{"messages":[{"content":[{"type":"text","text":"` + good + `"}]}]}`,
		`{"image_url":"` + good + `"}`,
		`{"image_url":["` + good + `"]}`,
		`{"image_url":{"` + good + `":"url"}}`,
		`{"image_url":{"url":["` + good + `"]}}`,
		`{"image_url":{"url":{"url":"` + good + `"}}}`,
		`{"url":"` + good + `"}`,
		`{"image_url":{"url":"` + good + `"}`,
	} {
		if got, err := photos.Rebuild([]byte(body), copies, 1<<30); err != nil || string(got) != body {
			t.Errorf("a name outside an image_url's url, or in a body that is not JSON: %v, changed %v", err, string(got) != body)
		}
	}
}

func TestACopyIsPaddedToA64KiBStep(t *testing.T) {
	t.Parallel()
	t.Log("intent: the approved plan pads each copy to 64 KB steps, at most 1 MB")
	for _, c := range []struct{ picture, plain int }{{0, 65536}, {65531, 65536}, {65532, 131072}, {1048571, 1048576}} {
		sealed, err := photos.Seal(clip.NewKey(), photos.NewID(), photos.Picture{Media: photos.PNG, Bytes: make([]byte, c.picture)})
		if err != nil || int64(len(sealed.Sealed)) != clip.SealedSize(int64(c.plain)) || !photos.OnStep(int64(len(sealed.Sealed))) {
			t.Errorf("a picture of %d bytes seals to %d, %v, want the size of %d plain bytes", c.picture, len(sealed.Sealed), err, c.plain)
		}
	}
	if _, err := photos.Seal(clip.NewKey(), photos.NewID(), photos.Picture{Media: photos.PNG, Bytes: make([]byte, 1048572)}); err == nil {
		t.Error("a picture one byte over the largest copy was sealed")
	}
	for _, off := range []int64{0, 1, 65536, clip.SealedSize(65535), clip.SealedSize(65537), clip.SealedSize(1048576 + 65536)} {
		if photos.OnStep(off) {
			t.Errorf("a copy of %d bytes reads as on a step", off)
		}
	}
}

func TestAListOfIDsReadsBackAndAnIDNeverPrints(t *testing.T) {
	t.Parallel()
	t.Log("intent: the approved plan lists the ids in one header and never logs an id")
	ids := []photos.ID{photos.NewID(), photos.NewID(), photos.NewID()}
	header := map[string][]string{photos.Header: {ids[0].Encode() + ", " + ids[1].Encode(), ids[2].Encode() + "," + ids[0].Encode()}}
	if got, ok := photos.ParseHeader(header); !ok || !slices.Equal(got, ids) {
		t.Errorf("the header reads as %d ids, %v, want the 3 it lists once each", len(got), ok)
	}
	for _, bad := range []string{"", "x", ids[0].Encode() + ",", strings.ToUpper(ids[0].Encode()) + "x"} {
		if _, ok := photos.ParseHeader(map[string][]string{photos.Header: {bad}}); ok {
			t.Errorf("the header %q reads as ids", bad)
		}
	}
	for _, said := range []string{fmt.Sprint(ids[0]), fmt.Sprintf("%+v %#v %s", ids, ids[0], sealedOf(ids[0]))} {
		if strings.Contains(said, ids[0].Encode()) || strings.Contains(said, ids[0].Encode()[:8]) {
			t.Errorf("printing an id says it: %q", said)
		}
	}
}

func sealedOf(id photos.ID) photos.Copy { return photos.Copy{ID: id} }

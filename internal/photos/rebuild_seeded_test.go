package photos_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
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

func TestARebuiltBodyIsTheInlineBodyByteForByteAndNeverOverTheCap(t *testing.T) {
	t.Parallel()
	t.Log("intent: the approved plan's rules that a rebuilt request equals today's byte for byte, and that its size never passes today's cap")
	for seed := range uint64(rebuildSeeds) {
		rng := rand.New(rand.NewPCG(seed, 0x70686f746f))
		held := make([]sentPhoto, 1+rng.IntN(4))
		for i := range held {
			held[i] = pickPhoto(t, rng)
		}
		named, inline := bodiesOf(rng, held)
		sent := bytes.Clone(named)
		got, err := photos.Rebuild(named, copiesOf(held), len(inline))
		if err != nil || !bytes.Equal(got, inline) {
			t.Fatalf("seed %d at a cap of the inline body's own %d bytes: %v, equal %v", seed, len(inline), err, bytes.Equal(got, inline))
		}
		if !bytes.Equal(named, sent) {
			t.Fatalf("seed %d: the rebuild wrote into the body it was given", seed)
		}
		if bytes.Equal(named, inline) {
			continue
		}
		if got, err := photos.Rebuild(named, copiesOf(held), len(inline)-1); !errors.Is(err, photos.ErrTooBig) || got != nil {
			t.Fatalf("seed %d one byte under the inline body: %d bytes and %v, want ErrTooBig", seed, len(got), err)
		}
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

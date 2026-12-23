package clipframes

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"image"
	"image/jpeg"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
)

func clipOf(t *testing.T, name string) []byte {
	t.Helper()
	clip, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return clip
}

func picturesOf(t *testing.T, clip []byte) []image.Image {
	t.Helper()
	read, err := Stills(t.Context(), clip)
	if err != nil {
		t.Fatal(err)
	}
	stills := make([]image.Image, len(read))
	for i, still := range read {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(still, "data:image/jpeg;base64,"))
		if err != nil {
			t.Fatal(err)
		}
		if stills[i], err = jpeg.Decode(bytes.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}
	return stills
}

func isRed(img image.Image, x, y float64) bool {
	b := img.Bounds()
	r, g, blue, _ := img.At(int(x*float64(b.Dx())), int(y*float64(b.Dy()))).RGBA()
	return r > 2*g && r > 2*blue
}

// why: grok.mp4 is a clip xAI made of a red ball that starts left of the middle of an oak table and rolls right, and
// small.mp4 is the same clip encoded again with pictures stored out of order, as H.264 allows.
func TestAClipsStillsShowItFromItsFirstPictureToItsLast(t *testing.T) {
	for name, size := range map[string]image.Point{"grok.mp4": {768, 434}, "small.mp4": {160, 90}} {
		stills := picturesOf(t, clipOf(t, name))
		if len(stills) != 16 {
			t.Fatalf("%s: %d stills, want 16", name, len(stills))
		}
		if got := stills[0].Bounds().Size(); got != size {
			t.Errorf("%s: a still is %v, want %v", name, got, size)
		}
		if !isRed(stills[0], 0.35, 0.46) {
			t.Errorf("%s: the first still has no red ball where the clip starts", name)
		}
		if isRed(stills[15], 0.35, 0.46) {
			t.Errorf("%s: the last still has the ball where the clip starts", name)
		}
	}
}

// why: the clip is a vendor's file read inside the process that relays every chat, so a damaged one ends in a refusal
// or in whole stills, never in a crash, another error or fewer stills passed off as all of them.
func TestSeededDamagedClipsAreReadWholeOrRefused(t *testing.T) {
	whole := clipOf(t, "small.mp4")
	refused := 0
	for seed := range uint64(400) {
		rng := rand.New(rand.NewPCG(8499, seed))
		clip := slices.Clone(whole)
		if rng.IntN(4) == 0 {
			clip = clip[:rng.IntN(len(clip))]
		}
		for range rng.IntN(8) {
			if len(clip) > 0 {
				clip[rng.IntN(len(clip))] = byte(rng.Uint32())
			}
		}
		stills, err := Stills(context.Background(), clip)
		switch {
		case errors.Is(err, ErrUnreadable):
			refused++
		case err != nil:
			t.Errorf("seed %d: %v, want ErrUnreadable", seed, err)
		case len(stills) == 0:
			t.Errorf("seed %d: read as whole with no still, want ErrUnreadable", seed)
		}
	}
	if refused < 100 {
		t.Errorf("%d of 400 damaged clips were refused, want at least 100", refused)
	}
	t.Logf("%d of 400 damaged clips were refused", refused)
}

// why: each still is one paid question to the picture check, and a clip's length is whatever its file says, so a file
// that claims hours is asked about no more often than the longest clip a model makes, with room to spare.
func TestAClipIsReadInSixteenToSixtyFourStills(t *testing.T) {
	for _, c := range []struct{ pictures, seconds, want int }{{5, 1, 5}, {25, 1, 16}, {720, 30, 32}, {60000, 86400, 64}} {
		if got := stillsOf(c.pictures, c.seconds); got != c.want {
			t.Errorf("%d pictures over %d seconds: %d stills, want %d", c.pictures, c.seconds, got, c.want)
		}
	}
}

// why: H.264 readers skip filler (unit type 12), so a clip can hold a picture this reader never sees and a player
// might treat differently. A clip is passed only when every picture its index lists was decoded.
func TestAClipWithAPictureTheReaderSkipsIsRefused(t *testing.T) {
	const filler = 12
	whole := clipOf(t, "small.mp4")
	index, err := videoTrack(whole)
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= index.samples; n++ {
		ranges, err := index.trak.GetRangesForSampleInterval(uint32(n), uint32(n))
		if err != nil {
			t.Fatal(err)
		}
		clip := slices.Clone(whole)
		for _, r := range ranges {
			for at := r.Offset; at < r.Offset+r.Size; at += naluLength + uint64(binary.BigEndian.Uint32(whole[at:])) {
				clip[at+naluLength] = filler
			}
		}
		if _, err := Stills(t.Context(), clip); !errors.Is(err, ErrUnreadable) {
			t.Errorf("picture %d of %d hidden: %v, want ErrUnreadable", n, index.samples, err)
		}
	}
}

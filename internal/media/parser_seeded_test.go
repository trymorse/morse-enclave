package media

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/rand/v2"
	"strings"
	"testing"
)

func makePNG(w, h int, extraChunks ...[2][]byte) []byte {
	var raw bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
	_ = png.Encode(&raw, img)
	src := raw.Bytes()
	if len(extraChunks) == 0 {
		return src
	}
	var out bytes.Buffer
	out.Write(src[:len(src)-12])
	for _, ch := range extraChunks {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ch[1])))
		out.Write(lenBuf[:])
		out.Write(ch[0])
		out.Write(ch[1])
		crc := crc32.ChecksumIEEE(append(bytes.Clone(ch[0]), ch[1]...))
		binary.BigEndian.PutUint32(lenBuf[:], crc)
		out.Write(lenBuf[:])
	}
	out.Write(src[len(src)-12:])
	return out.Bytes()
}

func makeJPEG(w, h int, segments ...struct {
	marker byte
	body   []byte
}) []byte {
	var raw bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	_ = jpeg.Encode(&raw, img, &jpeg.Options{Quality: 75})
	src := raw.Bytes()
	if len(segments) == 0 {
		return src
	}
	var out bytes.Buffer
	out.Write(src[:2])
	for _, s := range segments {
		out.Write([]byte{0xff, s.marker})
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(s.body)+2))
		out.Write(lb[:])
		out.Write(s.body)
	}
	out.Write(src[2:])
	return out.Bytes()
}

func makeWebPChunk(tag string, payload []byte) []byte {
	var out bytes.Buffer
	out.WriteString(tag)
	var lb [4]byte
	binary.LittleEndian.PutUint32(lb[:], uint32(len(payload)))
	out.Write(lb[:])
	out.Write(payload)
	if len(payload)%2 == 1 {
		out.WriteByte(0)
	}
	return out.Bytes()
}

func makeWebP(chunks ...[]byte) []byte {
	var body bytes.Buffer
	body.WriteString("WEBP")
	for _, c := range chunks {
		body.Write(c)
	}
	var out bytes.Buffer
	out.WriteString("RIFF")
	var lb [4]byte
	binary.LittleEndian.PutUint32(lb[:], uint32(body.Len()))
	out.Write(lb[:])
	out.Write(body.Bytes())
	return out.Bytes()
}

func c2paBox() []byte {
	box := make([]byte, 24)
	copy(box[4:8], "jumb")
	copy(box[12:20], "jumdc2pa")
	return box
}

func TestSeededMediaStripperAndRequestParsers(t *testing.T) {
	t.Log("intent: image stripping drops non-render metadata, preserves C2PA manifests, and image/video request parsers enforce every spec rule")
	rng := rand.New(rand.NewPCG(0x6d656469, 0x61736565))

	assertSeededStripping(t, rng)
	assertSeededImageRequests(t, rng)
	assertSeededVideoRequests(t, rng)
}

func assertSeededStripping(t *testing.T, rng *rand.Rand) {
	t.Helper()
	canary := []byte("EXIF-CANARY-" + strings.Repeat("x", 1+rng.IntN(16)))
	pngWithMeta := makePNG(16, 12, [2][]byte{[]byte("tEXt"), canary})
	got, err := ImageOf(pngWithMeta)
	if err != nil || got.MIME() != "image/png" || bytes.Contains(got.data, canary) {
		t.Fatalf("PNG strip failed: err=%v mime=%s hasCanary=%v", err, got.MIME(), bytes.Contains(got.data, canary))
	}
	pngSigned := makePNG(16, 12, [2][]byte{[]byte("tEXt"), canary}, [2][]byte{[]byte(pngC2PA), c2paBox()})
	gotSigned, err := ImageOf(pngSigned)
	if err != nil || !bytes.Equal(gotSigned.data, pngSigned) {
		t.Fatalf("signed PNG should stay whole: err=%v", err)
	}
	if _, err := ImageOf(pngWithMeta[:15]); err == nil {
		t.Error("truncated PNG accepted")
	}

	jpgWithMeta := makeJPEG(16, 12,
		struct {
			marker byte
			body   []byte
		}{markerCOM, canary},
		struct {
			marker byte
			body   []byte
		}{markerAPP2, append([]byte("ICC_PROFILE\x00"), 1, 2)},
		struct {
			marker byte
			body   []byte
		}{markerAPP14, []byte("Adobe\x00")},
	)
	gotJPG, err := ImageOf(jpgWithMeta)
	if err != nil || gotJPG.MIME() != "image/jpeg" || bytes.Contains(gotJPG.data, canary) {
		t.Fatalf("JPEG strip failed: err=%v hasCanary=%v", err, bytes.Contains(gotJPG.data, canary))
	}
	app11 := append([]byte(jpegJUMBF), 0, 0, 0, 0, 0, 0)
	app11 = append(app11, c2paBox()...)
	jpgSigned := makeJPEG(16, 12, struct {
		marker byte
		body   []byte
	}{markerAPP11, app11})
	gotJPGSigned, err := ImageOf(jpgSigned)
	if err != nil || !bytes.Equal(gotJPGSigned.data, jpgSigned) {
		t.Fatalf("signed JPEG should stay whole: err=%v", err)
	}
	if _, err := ImageOf([]byte{0xff, markerSOI, 0x00, 0x00}); err == nil {
		t.Error("unwalkable JPEG accepted")
	}
	assertSeededWebPStripping(t, canary)
}

func assertSeededWebPStripping(t *testing.T, canary []byte) {
	t.Helper()
	vp8x := make([]byte, 10)
	vp8x[0] = vp8xEXIF | vp8xXMP
	vp8x[4], vp8x[7] = 15, 11
	vp8l := append([]byte{0x2f, 0x0f, 0x00, 0x2c, 0x00}, make([]byte, 8)...)
	wp := makeWebP(makeWebPChunk("VP8X", vp8x), makeWebPChunk("VP8L", vp8l), makeWebPChunk("EXIF", canary))
	gotWP, err := ImageOf(wp)
	if err != nil || gotWP.MIME() != "image/webp" || bytes.Contains(gotWP.data, canary) {
		t.Fatalf("WebP strip failed: err=%v hasCanary=%v", err, bytes.Contains(gotWP.data, canary))
	}
	wpSigned := makeWebP(makeWebPChunk("VP8X", vp8x), makeWebPChunk("VP8L", vp8l), makeWebPChunk(webpC2PA, c2paBox()))
	gotWPSigned, err := ImageOf(wpSigned)
	if err != nil || !bytes.Equal(gotWPSigned.data, wpSigned) {
		t.Fatalf("signed WebP should stay whole: err=%v", err)
	}
	if _, err := ImageOf([]byte("not-an-image")); err == nil {
		t.Error("non-image accepted")
	}
	if _, err := NewImage("!!!not-base64"); err == nil {
		t.Error("bad base64 accepted")
	}
	if w, h, ok := imageSize(wp); !ok || w != 16 || h != 12 {
		t.Errorf("imageSize(VP8X) = %dx%d %v, want 16x12", w, h, ok)
	}
	wpLossless := makeWebP(makeWebPChunk("VP8L", vp8l))
	if _, _, ok := imageSize(wpLossless); !ok {
		t.Error("imageSize(VP8L) failed")
	}
	vp8 := make([]byte, 18)
	copy(vp8[3:6], "\x9d\x01\x2a")
	binary.LittleEndian.PutUint16(vp8[6:8], 32)
	binary.LittleEndian.PutUint16(vp8[8:10], 24)
	if w, h, ok := imageSize(makeWebP(makeWebPChunk("VP8 ", vp8))); !ok || w != 32 || h != 24 {
		t.Errorf("imageSize(VP8 ) = %dx%d %v", w, h, ok)
	}
}

func dataURLPNG(w, h int) string {
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(makePNG(w, h))
}

func assertSeededImageRequests(t *testing.T, rng *rand.Rand) {
	t.Helper()
	src := dataURLPNG(640, 480)
	mask := dataURLPNG(640, 480)
	wrongMask := dataURLPNG(320, 240)
	seed := int64(rng.IntN(MaxSeed))
	raw, _ := json.Marshal(map[string]any{
		"model": "qwen", "prompt": "a paper boat", "n": 2, "seed": seed,
		"negative_prompt": "blur", "images": []string{src}, "response_format": "b64_json",
	})
	req, err := ParseImageRequest(bytes.NewReader(raw))
	if err != nil || req.Size.AspectRatio != "4:3" || len(req.References()) != 1 || len(req.ReferenceDigests()) != 1 {
		t.Fatalf("ParseImageRequest valid: %v %+v", err, req)
	}
	if err := QwenImage3.CheckImages(req); err != nil {
		t.Fatalf("QwenImage3.CheckImages: %v", err)
	}
	if strings.Contains(req.String(), "paper boat") || req.GoString() != req.String() {
		t.Errorf("ImageRequest.String leaked prompt: %q", req.String())
	}
	assertSeededImageModesAndRejections(t, src, mask, wrongMask)
}

func assertSeededImageModesAndRejections(t *testing.T, src, mask, wrongMask string) {
	t.Helper()
	inpaintRaw, _ := json.Marshal(map[string]any{"model": "fill", "prompt": "fix", "images": []string{src}, "mask": mask})
	inpaintReq, err := ParseImageRequest(bytes.NewReader(inpaintRaw))
	if err != nil || Inpaint.CheckImages(inpaintReq) != nil || inpaintReq.Mask() == "" {
		t.Fatalf("inpaint valid failed: %v", err)
	}
	upscaleRaw, _ := json.Marshal(map[string]any{"model": "up", "images": []string{src}, "resolution": "2k"})
	upReq, err := ParseImageRequest(bytes.NewReader(upscaleRaw))
	if err != nil || Upscale.CheckImages(upReq) != nil {
		t.Fatalf("upscale valid failed: %v", err)
	}
	bgRaw, _ := json.Marshal(map[string]any{"model": "bg", "images": []string{src}})
	bgReq, err := ParseImageRequest(bytes.NewReader(bgRaw))
	if err != nil || RemoveBackground.CheckImages(bgReq) != nil {
		t.Fatalf("remove background valid failed: %v", err)
	}
	tinyRaw, _ := json.Marshal(map[string]any{"model": "up", "images": []string{dataURLPNG(100, 100)}, "resolution": "4k"})
	if tinyReq, err := ParseImageRequest(bytes.NewReader(tinyRaw)); err != nil || Upscale.CheckImages(tinyReq) == nil {
		t.Error("upscale past 10x accepted")
	}
	bigRaw, _ := json.Marshal(map[string]any{"model": "up", "images": []string{dataURLPNG(2048, 2048)}, "resolution": "2k"})
	if bigReq, err := ParseImageRequest(bytes.NewReader(bigRaw)); err != nil || Upscale.CheckImages(bigReq) == nil {
		t.Error("upscale already >= target accepted")
	}
	for _, bad := range []string{
		`{"prompt":"p"}`,
		`{"model":"m","prompt":"p","n":9}`,
		`{"model":"m","prompt":"p","aspect_ratio":"7:7"}`,
		`{"model":"m","prompt":"p","resolution":"8k"}`,
		`{"model":"m","prompt":"p","response_format":"url"}`,
		`{"model":"m","prompt":"p","seed":-1}`,
		`{"model":"m","prompt":"p","images":["https://example.com/a.png"]}`,
		`{"model":"m","prompt":"p","mask":"` + mask + `"}`,
		`{"model":"m","prompt":"p","images":["` + src + `"],"mask":"` + wrongMask + `"}`,
	} {
		if _, err := ParseImageRequest(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseImageRequest(%s) succeeded", bad)
		}
	}
}

func assertSeededVideoRequests(t *testing.T, _ *rand.Rand) {
	t.Helper()
	frame := dataURLPNG(640, 360)
	audioOn := true
	raw, _ := json.Marshal(map[string]any{
		"model": "vid", "prompt": "a boat", "seconds": 5, "image": frame, "last_image": frame, "audio": &audioOn,
	})
	req, err := ParseVideoRequest(bytes.NewReader(raw))
	if err != nil || req.AspectRatio != "16:9" || len(req.FrameDigests()) != 2 {
		t.Fatalf("ParseVideoRequest valid: %v %+v", err, req)
	}
	if _, err := Seedance25.ResolveVideo(*req); err != nil {
		t.Fatalf("Seedance25.ResolveVideo: %v", err)
	}
	if strings.Contains(req.String(), "boat") || req.GoString() != req.String() {
		t.Errorf("VideoRequest.String leaked prompt: %q", req.String())
	}
	for _, bad := range []string{
		`{"prompt":"p","seconds":5}`,
		`{"model":"m","prompt":" ","seconds":5}`,
		`{"model":"m","prompt":"p","seconds":0}`,
		`{"model":"m","prompt":"p","seconds":5,"last_image":"` + frame + `"}`,
		`{"model":"m","prompt":"p","seconds":5,"image":"` + frame + `","reference_images":["` + frame + `"]}`,
		`{"model":"m","prompt":"p","seconds":5,"aspect_ratio":"4:3"}`,
	} {
		if _, err := ParseVideoRequest(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseVideoRequest(%s) succeeded", bad)
		}
	}
	if _, err := MiniMaxH3Max.ResolveVideo(*req); err == nil {
		t.Error("ResolveVideo accepted audio on model without audio")
	}
	if _, err := Lookup(map[string]int{"a": 1}, ImageModel, "missing", "fal"); err == nil {
		t.Error("Lookup accepted missing model")
	}
}

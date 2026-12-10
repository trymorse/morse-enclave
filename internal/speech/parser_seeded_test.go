package speech

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestSeededSpeechRequestParserAndAudioCodec(t *testing.T) {
	t.Log("intent: speech.ParseRequest validates model, input length, voice pattern, and speed bounds, and Audio writes bytes without leaking text in String")
	rng := rand.New(rand.NewPCG(0x73706565, 0x63687365))

	voices := []string{"af_sky", "am_adam", "bf_emma", "zm_yunjian"}
	for range 16 {
		assertValidSpeechRequest(t, rng, voices)
	}
	assertSpeechRejectionsAndCodec(t)
}

func assertValidSpeechRequest(t *testing.T, rng *rand.Rand, voices []string) {
	t.Helper()
	v := voices[rng.IntN(len(voices))]
	speed := MinSpeed + rng.Float64()*(MaxSpeed-MinSpeed)
	text := "Say " + strings.Repeat("x", 1+rng.IntN(MaxInputChars-4))
	raw, _ := json.Marshal(map[string]any{"model": "kokoro-82m", "input": " " + text + " ", "voice": v, "speed": speed})
	req, err := ParseRequest(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseRequest valid: %v", err)
	}
	if req.Model != "kokoro-82m" || req.Input() != text || req.Voice() != v || req.Speed() != speed {
		t.Fatalf("parsed mismatch: %+v", req)
	}
	if strings.Contains(req.String(), "Say ") || req.GoString() != req.String() {
		t.Errorf("String leaked input or mismatched: %q", req.String())
	}
}

func assertSpeechRejectionsAndCodec(t *testing.T) {
	t.Helper()
	reqDefault, err := ParseRequest(strings.NewReader(`{"model":"kokoro-82m","input":"hi","voice":"af_sky"}`))
	if err != nil || reqDefault.Speed() != 1 {
		t.Fatalf("default speed = %v, %v", reqDefault, err)
	}

	badBodies := []string{
		`not json`,
		`{"model":"","input":"hi","voice":"af_sky"}`,
		`{"model":"m","input":"","voice":"af_sky"}`,
		`{"model":"m","input":"   ","voice":"af_sky"}`,
		`{"model":"m","input":123,"voice":"af_sky"}`,
		`{"model":"m","input":"` + strings.Repeat("a", MaxInputChars+1) + `","voice":"af_sky"}`,
		`{"model":"m","input":"hi","voice":"BAD"}`,
		`{"model":"m","input":"hi","voice":"af_sky","speed":0.4}`,
		`{"model":"m","input":"hi","voice":"af_sky","speed":2.1}`,
		`{"model":"m","input":"hi","voice":"af_sky","extra":1}`,
	}
	for _, b := range badBodies {
		if _, err := ParseRequest(strings.NewReader(b)); err == nil {
			t.Errorf("ParseRequest(%s) succeeded, want error", b)
		}
	}

	data := []byte("\xff\xf3\x84\xc4mp3")
	a := NewAudio(data)
	if !bytes.Equal(a.Bytes(), data) || a.GoString() != a.String() {
		t.Errorf("Audio methods: %q", a.String())
	}
	var out bytes.Buffer
	if err := a.Write(&out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Errorf("Audio.Write: %v %x", err, out.Bytes())
	}
}

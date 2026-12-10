package media_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"morse/backend/internal/media"
)

func provenanceStripped(t *testing.T, data []byte) []byte {
	t.Helper()
	img, err := media.NewImage(base64.StdEncoding.EncodeToString(data))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := media.WriteImages(&out, time.Unix(0, 0), []media.Image{img}); err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Data []struct {
			B64JSON string `json:"b64_json"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil || len(reply.Data) != 1 {
		t.Fatalf("reply %s: %v", out.String(), err)
	}
	got, err := base64.StdEncoding.DecodeString(reply.Data[0].B64JSON)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAnImageSignedWithC2PAComesBackByteForByteSoItsManifestStillVerifies(t *testing.T) {
	cases := map[string]struct{ manifest, unrendered string }{
		"signed.png":  {manifest: "caBX", unrendered: "tEXt"},
		"signed.jpg":  {manifest: "jumdc2pa", unrendered: "\xff\xe1\x00\x12Exif"},
		"signed.webp": {manifest: "C2PA", unrendered: "EXIF"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			in, err := os.ReadFile("testdata/c2pa/" + name)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(in, []byte(tc.manifest)) || !bytes.Contains(in, []byte(tc.unrendered)) {
				t.Fatalf("the fixture lacks its manifest %q or its metadata %q", tc.manifest, tc.unrendered)
			}
			if out := provenanceStripped(t, in); !bytes.Equal(out, in) {
				t.Errorf("the signed image changed: %d bytes became %d", len(in), len(out))
			}
		})
	}
}

package attestation

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
)

// why: the boot list, until a signed v6 vendor statement carries a newer one (internal/vendorpins). deploy/use-pins.sh
// copies it from the pins repository's v6/phala_server_images.json when that file is there.
//
//go:embed phala_server_images.json
var phalaServerImagesJSON []byte

var osImageHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ParsePhalaServerImages(raw []byte) ([]string, error) {
	var file struct {
		Version *int `json:"version"`
		Images  []struct {
			Name        string `json:"name"`
			OSImageHash string `json:"os_image_hash"`
		} `json:"images"`
	}
	if err := decodePins(raw, &file); err != nil {
		return nil, err
	}
	if file.Version == nil || *file.Version != 1 {
		return nil, fmt.Errorf("%w: model server images: version is not 1", ErrPins)
	}
	hashes := make([]string, 0, len(file.Images))
	for _, i := range file.Images {
		if i.Name == "" || !osImageHash.MatchString(i.OSImageHash) || slices.Contains(hashes, i.OSImageHash) {
			return nil, fmt.Errorf("%w: model server images: %q %q is unnamed, not a lowercase hex SHA-256 or listed twice", ErrPins, i.Name, i.OSImageHash)
		}
		hashes = append(hashes, i.OSImageHash)
	}
	return hashes, nil
}

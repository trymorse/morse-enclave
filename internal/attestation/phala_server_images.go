package attestation

import (
	_ "embed"
	"fmt"
	"regexp"
)

// why: the boot list, until a signed v7 vendor statement carries a newer one (internal/vendorpins). deploy/use-pins.sh
// copies it from the pins repository's v7/phala_server_images.json when that file is there.
//
//go:embed phala_server_images.json
var phalaServerImagesJSON []byte

const phalaServerImagesVersion = 2

var osImageHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ParsePhalaServerImages(raw []byte) ([]OSImage, error) {
	var file struct {
		Version *int      `json:"version"`
		Images  []OSImage `json:"images"`
	}
	if err := decodePins(raw, &file); err != nil {
		return nil, err
	}
	if file.Version == nil || *file.Version != phalaServerImagesVersion {
		return nil, fmt.Errorf("%w: model server images: version is not %d", ErrPins, phalaServerImagesVersion)
	}
	if err := checkImages(file.Images); err != nil {
		return nil, fmt.Errorf("%w: model server images: %w", ErrPins, err)
	}
	for _, i := range file.Images {
		if !osImageHash.MatchString(i.OSImageHash) {
			return nil, fmt.Errorf("%w: model server images: %q %q is not a lowercase hex SHA-256", ErrPins, i.Name, i.OSImageHash)
		}
	}
	return file.Images, nil
}

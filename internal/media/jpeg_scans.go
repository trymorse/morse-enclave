package media

import "bytes"

// why: 17 bytes of a progressive JPEG can ask the decoder to walk every block of the picture again, so a 256 KB upload
// at 2048 by 2048 took 67 seconds. libjpeg writes 10 such scans, or 18 for a CMYK picture.
const maxJPEGScans = 32

// why: a JPEG decoder starts a scan only at these two bytes and skips to them over fill bytes, comments and stray
// bytes, so counting them wherever they stand never counts too few, and entropy-coded data never holds them.
func TooManyScans(data []byte) bool {
	return bytes.Count(data, []byte{0xff, markerSOS}) > maxJPEGScans
}

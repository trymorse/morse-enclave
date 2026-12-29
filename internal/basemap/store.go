package basemap

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"time"

	"morse/backend/internal/objectstore"
)

const (
	ArchiveKey   = "basemap.pmtiles"
	PlacesKey    = "places.pmtiles"
	PlaceZoom    = 14
	fontsPrefix  = "fonts/"
	namesPrefix  = "names/"
	photosPrefix = "photos/"
	maxFontSize  = 1 << 20
	// why: a name file holds every division whose name starts with its three characters, worldwide, so a common start
	// such as "san" runs to a few megabytes of gzip.
	maxNamesSize = 8 << 20
	maxPhotoSize = 128 << 10
	SquareType   = "application/vnd.mapbox-vector-tile"
	FontType     = "application/x-protobuf"
	GzipType     = "application/gzip"
	PhotoType    = "image/jpeg"
)

var Fonts = []string{"Noto Sans Regular", "Noto Sans Medium", "Noto Sans Italic"}

var (
	squarePath = regexp.MustCompile(`^/squares/([0-9]{1,2})/([0-9]{1,6})/([0-9]{1,6})$`)
	fontPath   = regexp.MustCompile(`^/fonts/([A-Za-z ]{1,40})/([0-9]{1,5})-([0-9]{1,5})$`)
	placePath  = regexp.MustCompile(`^/places/14/([0-9]{1,5})/([0-9]{1,5})$`)
	namesPath  = regexp.MustCompile(`^/names/([a-z0-9]{1,3})$`)
	photoPath  = regexp.MustCompile(`^/photos/([a-f0-9]{8,64}(?:-(?:thumb|hero))?)\.jpg$`)
)

var ErrNoObject = errors.New("basemap: the store holds no such object")

type Objects func(ctx context.Context, key string, max int64) ([]byte, error)

type Store struct {
	archive *Archive
	places  *Archive
	object  Objects
}

func FromBucket(bucket *objectstore.Bucket, now func() time.Time) *Store {
	return New(bucketSpans{bucket, ArchiveKey}, bucketSpans{bucket, PlacesKey}, func(ctx context.Context, key string, max int64) ([]byte, error) {
		body, err := bucket.Read(ctx, key, 0, 0, max)
		if errors.Is(err, objectstore.ErrNotFound) {
			return nil, ErrNoObject
		}
		return body, err
	}, now)
}

func New(squares, places Reader, object Objects, now func() time.Time) *Store {
	return &Store{archive: NewArchive(squares, TileMVT, now), places: NewArchive(places, TileOther, now), object: object}
}

type bucketSpans struct {
	bucket *objectstore.Bucket
	key    string
}

func (b bucketSpans) ReadSpan(ctx context.Context, offset, length int64) ([]byte, error) {
	return b.bucket.Read(ctx, b.key, offset, length, length)
}

type square struct {
	z    uint8
	x, y uint32
}

func squareOf(path string) (square, bool) {
	m := squarePath.FindStringSubmatch(path)
	if m == nil {
		return square{}, false
	}
	z, _ := strconv.Atoi(m[1])
	x, _ := strconv.Atoi(m[2])
	y, _ := strconv.Atoi(m[3])
	if z > 15 || x >= 1<<z || y >= 1<<z {
		return square{}, false
	}
	return square{uint8(z), uint32(x), uint32(y)}, true
}

func placeOf(path string) (square, bool) {
	m := placePath.FindStringSubmatch(path)
	if m == nil {
		return square{}, false
	}
	x, _ := strconv.Atoi(m[1])
	y, _ := strconv.Atoi(m[2])
	if x >= 1<<PlaceZoom || y >= 1<<PlaceZoom {
		return square{}, false
	}
	return square{PlaceZoom, uint32(x), uint32(y)}, true
}

func namesOf(path string) (string, bool) {
	m := namesPath.FindStringSubmatch(path)
	if m == nil {
		return "", false
	}
	return namesPrefix + m[1] + ".json.gz", true
}

func photoOf(path string) (string, bool) {
	m := photoPath.FindStringSubmatch(path)
	if m == nil {
		return "", false
	}
	return photosPrefix + m[1] + ".jpg", true
}

func fontOf(path string) (string, bool) {
	m := fontPath.FindStringSubmatch(path)
	if m == nil {
		return "", false
	}
	first, _ := strconv.Atoi(m[2])
	last, _ := strconv.Atoi(m[3])
	known := false
	for _, f := range Fonts {
		known = known || f == m[1]
	}
	// why: MapLibre asks glyphs in ranges of 256 code points from a multiple of 256, up to the end of the BMP.
	if !known || first%256 != 0 || last != first+255 || last > 65535 {
		return "", false
	}
	return fontsPrefix + m[1] + "/" + m[2] + "-" + m[3] + ".pbf", true
}

func (s *Store) Allows(path string) bool {
	_, square := squareOf(path)
	_, font := fontOf(path)
	_, place := placeOf(path)
	_, names := namesOf(path)
	_, photo := photoOf(path)
	return square || font || place || names || photo
}

func (s *Store) ContentType(path string) string {
	_, place := placeOf(path)
	_, names := namesOf(path)
	_, photo := photoOf(path)
	switch _, font := fontOf(path); {
	case font:
		return FontType
	case place || names:
		return GzipType
	case photo:
		return PhotoType
	}
	return SquareType
}

// why: a square the archive lacks is open sea or past its zooms, where MapLibre draws an empty square fine.
func (s *Store) Get(ctx context.Context, path string) ([]byte, error) {
	if sq, ok := squareOf(path); ok {
		return emptyIfNone(s.archive.Square(ctx, sq.z, sq.x, sq.y))
	}
	// why: a square with no places and a name start no division has are as common as squares of open sea.
	if sq, ok := placeOf(path); ok {
		return emptyIfNone(s.places.Gzipped(ctx, sq.z, sq.x, sq.y))
	}
	if key, ok := namesOf(path); ok {
		return emptyIfNone(s.object(ctx, key, maxNamesSize))
	}
	if key, ok := photoOf(path); ok {
		return emptyIfNone(s.object(ctx, key, maxPhotoSize))
	}
	// why: a font has no file for a range it draws no glyph of, and MapLibre reads an empty range as no glyphs.
	if key, ok := fontOf(path); ok {
		return emptyIfNone(s.object(ctx, key, maxFontSize))
	}
	return nil, ErrNoSquare
}

func emptyIfNone(body []byte, err error) ([]byte, error) {
	if errors.Is(err, ErrNoSquare) || errors.Is(err, ErrNoObject) {
		return []byte{}, nil
	}
	return body, err
}

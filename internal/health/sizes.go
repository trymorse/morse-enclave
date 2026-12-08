package health

import "sync/atomic"

// why: health_quantile_ms divides a bound by 1000 to read microseconds as milliseconds, so a body_bytes quantile it
// reads is in thousands of bytes, and the dashboard's queries multiply it back.
type BoundBytes int64

type Sizes map[BoundBytes]uint64

type sizeHistogram struct {
	buckets [bucketCount]atomic.Uint64
}

func (h *sizeHistogram) record(n int64) {
	h.buckets[bucketOf(uint64(max(n, 0)))].Add(1)
}

func (h *sizeHistogram) drain() Sizes {
	sizes := Sizes{}
	for i := range h.buckets {
		if n := h.buckets[i].Swap(0); n > 0 {
			sizes[BoundBytes(bucketUpperBound(i).Microseconds())] = n
		}
	}
	return sizes
}

package podstate

import (
	"time"

	"morse/backend/internal/catalog"
)

type PlacementSample struct {
	Endpoint  catalog.EndpointID
	At        time.Time
	Mode      Mode
	Remainder uint16
	Headroom  bool
	// why: the signed pod the probe read, empty for the first pod; a sample of a pod the slot no longer holds is dropped.
	Pod string
}

// why: a charge records the route name its model resolved to, such as deepseek-v4.1-flash-1017, never the model id,
// so the Ultra demand mix counts charges by these names.
type DemandNames struct {
	Base  []string
	Ultra []string
}

func (p Pressure) HasHeadroom() bool {
	return p.Waiting == 0 && p.Running <= p.Limit-p.Limit/10-1
}

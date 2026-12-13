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
}

func (p Pressure) HasHeadroom() bool {
	return p.Waiting == 0 && p.Running <= p.Limit-p.Limit/10-1
}

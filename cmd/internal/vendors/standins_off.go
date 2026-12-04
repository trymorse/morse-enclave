//go:build !standinvendors

package vendors

import (
	"morse/backend/internal/attester"
	"morse/backend/internal/routes"
	"morse/backend/internal/tee"
)

func newGate(v tee.Vendor, _ *attester.Vendor, up attester.Upstream, d tee.Deps) tee.Gate {
	return v.NewGate(up, d)
}

func StandInRoutes(_ func(string) string, rts []routes.Route) ([]routes.Route, error) {
	return rts, nil
}

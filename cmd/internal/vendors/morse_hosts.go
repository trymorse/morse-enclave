package vendors

import (
	"fmt"
	"slices"

	"morse/backend/internal/attester"
	"morse/backend/internal/morsetee"
	"morse/backend/internal/routes"
)

// why: a Morse route with no approved host refuses every chat sent to it, so the routes file is refused instead.
func ReadMorseHosts(rts []routes.Route, environment string, getenv func(string) string) ([]morsetee.HostConfig, error) {
	if !slices.ContainsFunc(rts, servedByMorseHosts) {
		return nil, nil
	}
	hosts, err := morsetee.ListedHosts(environment, getenv)
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("routes.json sells a Morse GPU host model, and hosts.json lists no host for environment %q", environment)
	}
	return hosts, nil
}

func servedByMorseHosts(rt routes.Route) bool {
	return slices.ContainsFunc(append([]routes.Route{rt}, rt.Beside...), func(up routes.Route) bool {
		return up.Upstream == routes.Attested{Attester: attester.Morse}
	})
}

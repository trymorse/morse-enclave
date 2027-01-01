package morsetee

import (
	"fmt"

	"morse/backend/internal/attestation"
)

type launchOwners map[attestation.Register]string

func (owners launchOwners) claim(hostID string, identity attestation.MorseHostIdentity) error {
	if identity == nil {
		return fmt.Errorf("morsetee: host %q has no measured identity", hostID)
	}
	launch, err := identity.LaunchRTMR3()
	if err != nil {
		return fmt.Errorf("morsetee: host %q: %w", hostID, err)
	}
	if other, taken := owners[launch]; taken {
		return fmt.Errorf("morsetee: hosts %q and %q share one measured identity", other, hostID)
	}
	owners[launch] = hostID
	return nil
}

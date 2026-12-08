package door

import "morse/backend/internal/door/wire"

type Trust = wire.Trust

const witnessK = wire.WitnessK

var (
	pinsSigner = wire.PinsSigner
	witnesses  = wire.Witnesses
)

func Production() (Trust, error) { return wire.Production() }

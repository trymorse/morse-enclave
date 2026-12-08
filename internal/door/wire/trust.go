package wire

import (
	"morse/backend/internal/pinsig"
	"morse/backend/internal/sigstore/rekorv2"
	"morse/backend/internal/sigstore/tuf"
)

type Trust struct {
	Root      pinsig.TrustRoot
	Identity  pinsig.Identity
	Witnesses rekorv2.WitnessPolicy
	TUFRoot   []byte
}

var PinsSigner = pinsig.Identity{
	Issuer:              "https://token.actions.githubusercontent.com",
	SourceRepositoryURI: "https://github.com/trymorse/morse-pins",
	SourceRepositoryID:  "1437511167",
	SourceOwnerID:       "345029672",
	Workflow:            ".github/workflows/sign.yml",
	Ref:                 pinsig.ExactRef("refs/heads/main"),
	Triggers:            []string{"push", "schedule"},
}

const WitnessK = 3

type Witness struct {
	VKey     string
	Operator string
}

var Witnesses = []Witness{
	{"krabbel.ct.ipng.ch+4b10dbd8+BO4sLOtnhktlqMCejDx9C5LDd+/xZxbmBb6BP9ZD2Def", "IPng Networks"},
	{"staging.witness.transparency.goog/ring-any-bells+2e1a8dc9+BG5JTpLc3FJtwzgh1Uv+Qelz9qeOH2bfWjS1s0s+y4rL", "TrustFabric"},
	{"witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv", "Mullvad VPN"},
	{"witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G", "Geomys"},
}

func witnessPolicy() (rekorv2.WitnessPolicy, error) {
	var parsed []rekorv2.Witness
	for _, w := range Witnesses {
		p, err := rekorv2.ParseWitness(w.VKey, w.Operator)
		if err != nil {
			return rekorv2.WitnessPolicy{}, err
		}
		parsed = append(parsed, p)
	}
	return rekorv2.NewWitnessPolicy(WitnessK, parsed...)
}

func Production() (Trust, error) {
	root, err := pinsig.PublicGood()
	if err != nil {
		return Trust{}, err
	}
	policy, err := witnessPolicy()
	if err != nil {
		return Trust{}, err
	}
	return Trust{Root: root, Identity: PinsSigner, Witnesses: policy, TUFRoot: tuf.SigstoreRoot()}, nil
}

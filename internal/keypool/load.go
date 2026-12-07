package keypool

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

var ErrUnset = errors.New("is unset")

const MaxSlots = 16

const maxScanSlot = 64

type Mode uint8

const (
	ModeActiveActive Mode = iota
	ModeActiveStandby
)

type Slot struct {
	Number  int
	EnvName string
	Value   string
}

func (s Slot) String() string { return s.EnvName }

func (s Slot) GoString() string {
	return fmt.Sprintf("keypool.Slot{Number:%d, EnvName:%q}", s.Number, s.EnvName)
}

func Load(getenv func(string) string, baseEnv string) ([]Slot, error) {
	return LoadLookup(func(name string) (string, bool) {
		val := getenv(name)
		if val == "" {
			return "", false
		}
		return val, true
	}, baseEnv)
}

func LoadLookup(lookup func(string) (string, bool), baseEnv string) ([]Slot, error) {
	if baseEnv == "" {
		return nil, fmt.Errorf("keypool: base env name is empty")
	}
	if _, ok := lookup(baseEnv + "_0"); ok {
		return nil, fmt.Errorf("%s_0 is not a valid key slot: slot 1 is %s", baseEnv, baseEnv)
	}
	if _, ok := lookup(baseEnv + "_1"); ok {
		return nil, fmt.Errorf("%s_1 is not a valid key slot: slot 1 is %s", baseEnv, baseEnv)
	}
	for n := 0; n <= MaxSlots; n++ {
		name := fmt.Sprintf("%s_0%d", baseEnv, n)
		if _, ok := lookup(name); ok {
			return nil, fmt.Errorf("%s has a leading zero; use %s_2 through %s_%d", name, baseEnv, baseEnv, MaxSlots)
		}
	}
	primary, ok := lookup(baseEnv)
	if !ok || strings.TrimSpace(primary) == "" {
		return nil, fmt.Errorf("%s %w", baseEnv, ErrUnset)
	}
	slots := []Slot{{Number: 1, EnvName: baseEnv, Value: primary}}
	for n := 2; n <= MaxSlots; n++ {
		name := baseEnv + "_" + strconv.Itoa(n)
		val, present := lookup(name)
		if !present {
			continue
		}
		if strings.TrimSpace(val) == "" {
			return nil, fmt.Errorf("%s is empty", name)
		}
		slots = append(slots, Slot{Number: n, EnvName: name, Value: val})
	}
	for n := MaxSlots + 1; n <= maxScanSlot; n++ {
		name := baseEnv + "_" + strconv.Itoa(n)
		if _, present := lookup(name); present {
			return nil, fmt.Errorf("%s exceeds max key slot %d", name, MaxSlots)
		}
	}
	if err := rejectDuplicates(slots); err != nil {
		return nil, err
	}
	return slots, nil
}

func LoadEnviron(environ []string, baseEnv string) ([]Slot, error) {
	if baseEnv == "" {
		return nil, fmt.Errorf("keypool: base env name is empty")
	}
	values := make(map[string]string, len(environ))
	prefix := baseEnv + "_"
	var bad []string
	for _, kv := range environ {
		name, val, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			continue
		}
		values[name] = val
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		suffix := name[len(prefix):]
		if !isASCIIDigits(suffix) {
			continue
		}
		if len(suffix) > 1 && suffix[0] == '0' {
			bad = append(bad, fmt.Sprintf("%s has a leading zero; use %s_2 through %s_%d", name, baseEnv, baseEnv, MaxSlots))
			continue
		}
		n, err := strconv.Atoi(suffix)
		if err != nil || n > MaxSlots {
			bad = append(bad, fmt.Sprintf("%s exceeds max key slot %d", name, MaxSlots))
			continue
		}
		if n < 2 {
			bad = append(bad, fmt.Sprintf("%s is not a valid key slot: slot 1 is %s", name, baseEnv))
		}
	}
	if len(bad) > 0 {
		slices.Sort(bad)
		return nil, fmt.Errorf("%s", bad[0])
	}
	return LoadLookup(func(name string) (string, bool) {
		val, ok := values[name]
		return val, ok
	}, baseEnv)
}

func rejectDuplicates(slots []Slot) error {
	seen := make(map[[32]byte]string, len(slots))
	for _, s := range slots {
		sum := sha256.Sum256([]byte(s.Value))
		if prev, dup := seen[sum]; dup {
			return fmt.Errorf("duplicate API key value in %s and %s", prev, s.EnvName)
		}
		seen[sum] = s.EnvName
	}
	return nil
}

func IsNumericCompanion(name string, baseEnvs []string) bool {
	for _, base := range baseEnvs {
		if base == "" || len(name) <= len(base)+1 || !strings.HasPrefix(name, base+"_") {
			continue
		}
		if isASCIIDigits(name[len(base)+1:]) {
			return true
		}
	}
	return false
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

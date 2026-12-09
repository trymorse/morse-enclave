package plankind

import (
	"database/sql/driver"
	"strings"

	"morse/backend/internal/enum"
)

type Kind uint8

const (
	Free Kind = iota
	Pro
	Max
	Ultra
)

var names = enum.Names[Kind]{Free: "free", Pro: "pro", Max: "max", Ultra: "ultra"}

func Parse(name string) (Kind, bool) { return names.Parse(name) }

func All() []Kind { return names.Values() }

func (k Kind) Valid() bool { return names.Valid(k) }

func (k Kind) Title() string {
	name := k.String()
	return strings.ToUpper(name[:1]) + name[1:]
}

func (k Kind) String() string { return names.String(k) }

func (k Kind) MarshalText() ([]byte, error) { return names.MarshalText(k) }

func (k *Kind) UnmarshalText(text []byte) error { return names.UnmarshalText(k, text) }

func (k Kind) Value() (driver.Value, error) { return names.Value(k) }

func (k *Kind) Scan(src any) error { return names.Scan(k, src) }

func (k Kind) AtLeast(floor Kind) bool { return k >= floor }

func (k Kind) Paid() bool { return k != Free }

func List() string { return names.List() }

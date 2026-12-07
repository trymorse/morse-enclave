package vsock

import (
	"fmt"
	"strconv"
	"strings"
)

type Addr struct {
	CID  uint32
	Port uint32
}

func (a Addr) Network() string { return "vsock" }

func (a Addr) String() string { return fmt.Sprintf("%d:%d", a.CID, a.Port) }

func ParseAddr(raw string) (Addr, error) {
	cidText, portText, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok || strings.Contains(portText, ":") {
		return Addr{}, fmt.Errorf("vsock: %q must be cid:port, such as 16:8080", raw)
	}
	cid, err := strconv.ParseUint(cidText, 10, 32)
	if err != nil || cid == 0 {
		return Addr{}, fmt.Errorf("vsock: %q has an invalid CID", raw)
	}
	port, err := ParsePort(portText)
	if err != nil {
		return Addr{}, fmt.Errorf("vsock: %q: %w", raw, err)
	}
	return Addr{CID: uint32(cid), Port: port}, nil
}

func ParsePort(raw string) (uint32, error) {
	port, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 32)
	if err != nil || port == 0 {
		return 0, fmt.Errorf("vsock: port %q must be between 1 and 4294967295", raw)
	}
	return uint32(port), nil
}

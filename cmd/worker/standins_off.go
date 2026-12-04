//go:build !standinvendors

package main

import (
	"net/http"

	"morse/backend/internal/nitro"
)

func standIns(func(string) string, string, nitro.Attester, *http.Transport) error { return nil }

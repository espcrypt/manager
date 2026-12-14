package main

import (
	"strconv"

	"espcrypt/internal/statickeys"
	"espcrypt/internal/vault"
)

func itoa(n int) string { return strconv.Itoa(n) }

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func listStaticKeyNames(d vault.KeyStore) ([]statickeys.Key, error) { return statickeys.List(d) }

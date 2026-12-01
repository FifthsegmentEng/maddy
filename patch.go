// zut.no patches applied to upstream maddy and go-imap-sql before building.
// Each edit must match exactly once, so an upstream upgrade that moves code fails loudly.
package main

import (
	"fmt"
	"os"
	"strings"
)

func edit(file, from, to string) {
	b, err := os.ReadFile(file)
	if err != nil {
		panic(err)
	}
	src := string(b)
	n := strings.Count(src, from)
	if n != 1 {
		panic(fmt.Sprintf("%s: expected 1 match for %q, found %d", file, from, n))
	}
	if err := os.WriteFile(file, []byte(strings.Replace(src, from, to, 1)), 0644); err != nil {
		panic(err)
	}
}

func main() {
	// Patches will be added here as we wire up per-user encryption.
	_ = edit
}

// SPDX-License-Identifier: MIT
// v2-only fixture. EXCLUDED from G1-G4: the MVP analyzer neither parses nor executes this file.
// No network, no process spawning, no secrets.
package main

func price(amount int64) int64 {
	return amount + 1
}

func subtotal(items int) int64 {
	return int64(items)
}

func main() {
	_ = price(subtotal(0))
}

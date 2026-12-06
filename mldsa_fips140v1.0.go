//go:build fips140v1.0

package cnsa

// mldsaAvailable is false when building against v1.0.0 of the Go
// Cryptographic Module (GOFIPS140=v1.0.0), which does not include ML-DSA.
const mldsaAvailable = false

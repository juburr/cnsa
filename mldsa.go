//go:build !fips140v1.0

package cnsa

// mldsaAvailable reports whether the standard library implements ML-DSA in
// this build.
const mldsaAvailable = true

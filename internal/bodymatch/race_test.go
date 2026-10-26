//go:build race

package bodymatch

// raceEnabled: timing bounds do not apply under the race detector.
const raceEnabled = true

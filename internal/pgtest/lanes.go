package pgtest

import "os"

// WriterLanes lets the same fixtures qualify the optional scheduler without
// changing production defaults or the fixture's catalog selection.
func WriterLanes() int {
	if os.Getenv("SENTRY_TEST_WRITER_LANES") == "3" {
		return 3
	}
	return 0
}

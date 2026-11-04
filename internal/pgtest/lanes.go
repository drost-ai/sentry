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

// bucketLayout is linked only into explicit diagnostic test binaries.
var bucketLayout string

func BucketPartitions() bool {
	switch bucketLayout {
	case "flat":
		return false
	case "partitioned":
		return true
	case "":
		switch os.Getenv("SENTRY_TEST_BUCKET_PARTITIONS") {
		case "", "0":
			return false
		case "1":
			return true
		default:
			panic("SENTRY_TEST_BUCKET_PARTITIONS must be 0 or 1")
		}
	default:
		panic("unknown linked test catalog layout")
	}
}

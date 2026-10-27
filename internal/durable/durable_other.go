//go:build !darwin

package durable

import "os"

func barrier(files []*os.File) error { return parallel(files) }

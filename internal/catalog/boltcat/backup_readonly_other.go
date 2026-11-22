//go:build !linux

package boltcat

// AdviseBackupReadAhead leaves the original mapping on other platforms.
func (b *Backend) AdviseBackupReadAhead() bool { return false }

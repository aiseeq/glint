//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

// journalFileIdentity is the device and the inode of the open journal file: the two tell a replaced file from the one
// the fingerprint was taken of, whatever its name is now.
func journalFileIdentity(f *os.File) (dev, ino uint64, err error) {
	info, err := f.Stat()
	if err != nil {
		return 0, 0, fmt.Errorf("stat: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("stat_t unavailable")
	}
	return uint64(stat.Dev), uint64(stat.Ino), nil
}

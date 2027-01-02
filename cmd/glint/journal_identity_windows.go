//go:build windows

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// journalFileIdentity is the volume and the file index of the open journal file: the Windows pair that tells a replaced
// file from the one the fingerprint was taken of, as device and inode do on Unix.
func journalFileIdentity(f *os.File) (dev, ino uint64, err error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return 0, 0, fmt.Errorf("GetFileInformationByHandle: %w", err)
	}
	index := uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
	return uint64(info.VolumeSerialNumber), index, nil
}

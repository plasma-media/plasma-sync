//go:build linux

package storage

import "golang.org/x/sys/unix"

func publishBackup(temp, target string) error {
	return unix.Renameat2(unix.AT_FDCWD, temp, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
}

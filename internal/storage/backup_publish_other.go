//go:build !linux

package storage

import "os"

func publishBackup(temp, target string) error {
	// Link atomically publishes the already synced inode and fails if the target
	// exists. Removing the temporary name afterwards does not affect that inode.
	if err := os.Link(temp, target); err == nil {
		return os.Remove(temp)
	} else if os.IsExist(err) {
		return err
	}
	// Filesystems without hard links use an exclusive reservation. All competing
	// publishers must acquire this name before renaming, so existing backups are
	// never replaced. An interrupted fallback may leave an empty reservation;
	// unlike Link/renameat2, this path cannot promise atomic crash publication.
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(target)
		return err
	}
	if err := os.Rename(temp, target); err != nil {
		_ = os.Remove(target)
		return err
	}
	return nil
}

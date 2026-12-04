package runtimecore

import (
	"os"
	"syscall"
)

// Atomic file.write creates an independent, manager-owned 0600 regular file.
// Reuse must not preserve changed permissions/ownership or a physical hardlink.
func reusableEnsuredFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && stat.Mode&07777 == 0600 &&
		stat.Uid == uint32(os.Geteuid()) && stat.Gid == uint32(os.Getegid()) && stat.Nlink == 1
}

func sameEnsuredFile(before, after os.FileInfo) bool {
	if !reusableEnsuredFile(before) || !reusableEnsuredFile(after) || !os.SameFile(before, after) {
		return false
	}
	a := before.Sys().(*syscall.Stat_t)
	b := after.Sys().(*syscall.Stat_t)
	// atime may advance because of our own read. Content/metadata changes must
	// not be mistaken for the bytes we just checked, even if mtime is restored.
	return a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

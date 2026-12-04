package runtimecore

import (
	"bytes"
	"io"
	"os"
	"strings"
)

// unchangedWorkspaceFile is an optional fast path for explicit file.ensure.
// The caller holds both the Service and exclusive workspace locks and has
// already rejected ordinary symlinks/special files. Managed aliases always use
// the original publication path, even when their current bytes are identical.
// Compare the live bytes on every call; no remembered version/hash grants reuse.
// Any unreadable or unprovable state falls back to ordinary atomic replacement.
func unchangedWorkspaceFile(root, virtual, target string, expected []byte) bool {
	before, err := os.Lstat(target)
	if err != nil || !reusableEnsuredFile(before) || before.Size() != int64(len(expected)) {
		return false
	}
	file, err := os.OpenInRoot(root, strings.TrimPrefix(virtual, "/"))
	if err != nil {
		return false
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !sameEnsuredFile(before, opened) {
		return false
	}
	content, err := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
	if err != nil || !bytes.Equal(content, expected) {
		return false
	}
	after, err := file.Stat()
	if err != nil || !sameEnsuredFile(opened, after) {
		return false
	}
	current, err := os.Lstat(target)
	return err == nil && sameEnsuredFile(after, current)
}

//go:build !linux

package runtimecore

import "os"

// Development hosts without the Linux ownership/link metadata keep the exact
// replacement behavior. A successful ensure never relies on an incomplete stat.
func reusableEnsuredFile(os.FileInfo) bool          { return false }
func sameEnsuredFile(os.FileInfo, os.FileInfo) bool { return false }

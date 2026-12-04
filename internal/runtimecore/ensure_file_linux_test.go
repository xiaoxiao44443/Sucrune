package runtimecore

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestEnsureFileKeepsUnchangedPrivateInodeAndMtime(t *testing.T) {
	service, env, root := ensureTestWorkspace(t)
	content := []byte("APK static asset")
	success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", content)))
	asset := filepath.Join(root, "asset")
	oldTime := time.Unix(1000000000, 123456000)
	if err := os.Chtimes(asset, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(asset)
	if err != nil {
		t.Fatal(err)
	}
	if success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", content))).Changed {
		t.Fatal("unchanged private asset was rewritten")
	}
	after, err := os.Stat(asset)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("unchanged asset identity or mtime changed")
	}
	// A changed byte must be detected even with the same length and old mtime.
	changed := append([]byte(nil), content...)
	changed[0] ^= 1
	if err := os.WriteFile(asset, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(asset, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if !success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", content))).Changed {
		t.Fatal("metadata cache hid a same-size content edit")
	}
	ensureTestBytes(t, asset, content)
}

func TestEnsureFileRepairsChangedPermissionsAndUnreadableFiles(t *testing.T) {
	for _, mode := range []os.FileMode{0644, 0700, 0000} {
		t.Run(mode.String(), func(t *testing.T) {
			service, env, root := ensureTestWorkspace(t)
			content := []byte("private asset")
			success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", content)))
			asset := filepath.Join(root, "asset")
			if err := os.Chmod(asset, mode); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(asset)
			if err != nil {
				t.Fatal(err)
			}
			if !success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", content))).Changed {
				t.Fatal("changed permissions were retained")
			}
			after, err := os.Stat(asset)
			if err != nil || after.Mode().Perm() != 0600 || os.SameFile(before, after) {
				t.Fatal("expected a newly published private asset")
			}
			ensureTestBytes(t, asset, content)
		})
	}
}

func TestEnsureFileRejectsFifoWithoutOpeningIt(t *testing.T) {
	service, env, root := ensureTestWorkspace(t)
	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0600); err != nil {
		t.Skipf("FIFO fixture unavailable: %v", err)
	}
	failure(t, call(t, service, ensureTestRequest(env, "fifo", nil)), "unsafe_path")
}

func TestEnsureFileDetectsCtimeChangeWithRestoredMtime(t *testing.T) {
	asset := filepath.Join(t.TempDir(), "asset")
	if err := os.WriteFile(asset, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(asset)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(asset, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(asset)
	if err != nil {
		t.Fatal(err)
	}
	a, b := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	if a.Ctim == b.Ctim {
		t.Skip("filesystem ctime granularity did not record the metadata update")
	}
	if sameEnsuredFile(before, after) {
		t.Fatal("restoring mtime concealed a concurrent metadata change")
	}
}

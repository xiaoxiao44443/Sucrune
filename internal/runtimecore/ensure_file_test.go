package runtimecore

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type ensureFileResult struct {
	Path    string `json:"path"`
	Size    int    `json:"size"`
	Changed bool   `json:"changed"`
}

func ensureTestRequest(env, name string, body []byte) map[string]any {
	return map[string]any{"op": "file.ensure", "env_id": env, "path": name,
		"content_base64": base64.StdEncoding.EncodeToString(body)}
}

func ensureTestWorkspace(t *testing.T) (*Service, string, string) {
	t.Helper()
	service := openTestService(t, t.TempDir())
	env := createTestEnvironment(t, service, "static assets")
	paths, err := service.catalog.Paths(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	return service, env.ID, paths.Workspace
}

func ensureTestBytes(t *testing.T, file string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("file content mismatch: %v", err)
	}
}

func TestEnsureFilePublishesMissingAndChangedContents(t *testing.T) {
	service, env, root := ensureTestWorkspace(t)
	for _, content := range [][]byte{{0, 1, 0xff, '\n'}, {0, 2, 0xff, '\n'}, {}} {
		result := success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", content)))
		if !result.Changed || result.Path != "/asset" || result.Size != len(content) {
			t.Fatalf("unexpected publication result: %+v", result)
		}
		ensureTestBytes(t, filepath.Join(root, "asset"), content)
	}
	// Existing oversized files must be replaceable without reading them all.
	if err := os.WriteFile(filepath.Join(root, "asset"), bytes.Repeat([]byte("x"), MaxFileBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if !success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", []byte("small")))).Changed {
		t.Fatal("oversized existing file was retained")
	}
	ensureTestBytes(t, filepath.Join(root, "asset"), []byte("small"))
}

func TestEnsureFilePreservesWriteValidationAndBounds(t *testing.T) {
	service, env, root := ensureTestWorkspace(t)
	maximum := bytes.Repeat([]byte{0xad}, MaxFileBytes)
	success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", maximum)))
	failure(t, call(t, service, ensureTestRequest(env, "asset", append(maximum, 0))), "too_large")
	ensureTestBytes(t, filepath.Join(root, "asset"), maximum)
	bad := ensureTestRequest(env, "asset", nil)
	bad["content_base64"] = "not base64!"
	failure(t, call(t, service, bad), "invalid_arguments")
	for _, name := range []string{"../outside", "/a/../outside", `a\b`, "C:/outside", "/file:stream", "\x00bad"} {
		failure(t, call(t, service, ensureTestRequest(env, name, nil)), "unsafe_path")
	}
	failure(t, call(t, service, ensureTestRequest(env, "/", nil)), "invalid_arguments")
	failure(t, call(t, service, ensureTestRequest(env, "/missing/file", nil)), "not_found")
	if err := os.Mkdir(filepath.Join(root, "directory"), 0700); err != nil {
		t.Fatal(err)
	}
	failure(t, call(t, service, ensureTestRequest(env, "directory", nil)), "unsafe_path")
	ensureTestBytes(t, filepath.Join(root, "asset"), maximum)
}

func TestEnsureFileDetachesPhysicalHardlinkEvenForEqualBytes(t *testing.T) {
	service, env, root := ensureTestWorkspace(t)
	content := []byte("same bytes")
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "first", content)))
	if err := os.Link(first, second); err != nil {
		t.Skipf("physical hardlinks are unavailable: %v", err)
	}
	if !success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "first", content))).Changed {
		t.Fatal("equal bytes retained a physical hardlink")
	}
	if err := os.WriteFile(second, []byte("alias edit"), 0600); err != nil {
		t.Fatal(err)
	}
	ensureTestBytes(t, first, content)
	ensureTestBytes(t, second, []byte("alias edit"))
}

func TestEnsureFileDetachesManagedAliasEvenForEqualBytes(t *testing.T) {
	service, env, root := ensureTestWorkspace(t)
	store := root + inodeStoreSuffix
	if err := os.Mkdir(store, 0700); err != nil {
		t.Fatal(err)
	}
	content := []byte("shared content")
	staged := filepath.Join(store, "pending")
	if err := os.WriteFile(staged, content, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(staged)
	if err != nil {
		t.Fatal(err)
	}
	id, err := fileInodeID(file)
	file.Close()
	if err != nil {
		t.Skipf("compatible file identity is unavailable: %v", err)
	}
	body := filepath.Join(store, id)
	if err := os.Rename(staged, body); err != nil {
		t.Fatal(err)
	}
	refs := body + ".refs"
	if err := os.WriteFile(refs, []byte{2, 0, 0, 0}, 0600); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(root, "first")
	if err := os.Symlink(inodeMarkerPrefix+id, first); err != nil {
		t.Skipf("internal symlink fixture is unavailable: %v", err)
	}
	if err := os.Symlink(inodeMarkerPrefix+id, filepath.Join(root, "second")); err != nil {
		t.Fatal(err)
	}
	if !success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "first", content))).Changed {
		t.Fatal("equal bytes retained a managed alias")
	}
	info, err := os.Lstat(first)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatal("ensured asset is not an independent regular file")
	}
	counts, err := os.ReadFile(refs)
	if err != nil || len(counts) != 4 || binary.LittleEndian.Uint32(counts) != 1 {
		t.Fatal("managed alias count was not preserved")
	}
	if err := os.WriteFile(body, []byte("later alias edit"), 0600); err != nil {
		t.Fatal(err)
	}
	ensureTestBytes(t, first, content)
	read := success[struct {
		Body []byte `json:"content_base64"`
	}](t,
		call(t, service, map[string]any{"op": "file.read", "env_id": env, "path": "second"}))
	if string(read.Body) != "later alias edit" {
		t.Fatal("the remaining managed alias changed identity")
	}
}

func TestEnsureFileRejectsOrdinarySymlinkWithoutTouchingTarget(t *testing.T) {
	service, env, root := ensureTestWorkspace(t)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "alias")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	failure(t, call(t, service, ensureTestRequest(env, "alias", []byte("outside"))), "unsafe_path")
	ensureTestBytes(t, outside, []byte("outside"))
}

func TestEnsureFileDoesNotChangeOrdinaryWriteSemantics(t *testing.T) {
	service, env, root := ensureTestWorkspace(t)
	content := []byte("unchanged")
	success[ensureFileResult](t, call(t, service, ensureTestRequest(env, "asset", content)))
	asset := filepath.Join(root, "asset")
	oldTime := time.Unix(1000000000, 0)
	if err := os.Chtimes(asset, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(asset)
	if err != nil {
		t.Fatal(err)
	}
	// Capture identity through an open descriptor: Windows FileInfo can defer
	// loading its file ID until SameFile, after this path has been replaced.
	identity := func() string {
		t.Helper()
		file, err := os.Open(asset)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		id, err := fileInodeID(file)
		if err != nil {
			t.Skipf("file identity unavailable: %v", err)
		}
		return id
	}
	beforeID := identity()
	request := ensureTestRequest(env, "asset", content)
	request["op"] = "file.write"
	result := success[map[string]any](t, call(t, service, request))
	if _, added := result["changed"]; added {
		t.Fatal("ordinary file.write result shape changed")
	}
	after, err := os.Stat(asset)
	if err != nil || beforeID == identity() || before.ModTime().Equal(after.ModTime()) {
		t.Fatal("ordinary write stopped publishing a fresh file")
	}
}

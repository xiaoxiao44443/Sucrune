package runtimecore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

func prunePolicy(maxAge time.Duration, count int64, minAge time.Duration) request {
	maximum, minimum := maxAge.Milliseconds(), minAge.Milliseconds()
	return request{MaxAgeMillis: &maximum, MaxRecords: &count, MinAgeMillis: &minimum}
}

func writePruneFixture(t *testing.T, service *Service, envID, state string, created, finished time.Time) Execution {
	t.Helper()
	initial := success[Execution](t, call(t, service, map[string]any{"op": "exec.create", "env_id": envID}))
	initial.CreatedAt = created
	write := func(name string, record Execution) {
		t.Helper()
		data, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(service.root, "executions", initial.ExecutionID, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("initial.json", initial)
	if state == "running" {
		return initial
	}
	record := success[Execution](t, call(t, service, map[string]any{
		"op": "exec.finish", "execution_id": initial.ExecutionID, "state": state, "exit_code": 0,
		"stdout": "preserved output", "result": map[string]any{"diagnostic": true},
	}))
	record.FinishedAt = &finished
	write("terminal.json", record)
	return record
}

func TestExecutionPruneAgeCountAndGraceProtectRunning(t *testing.T) {
	service := openTestService(t, t.TempDir())
	env := createTestEnvironment(t, service, "prune")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	created := now.Add(-30 * 24 * time.Hour)
	recent := writePruneFixture(t, service, env.ID, "exited", created, now.Add(-20*time.Minute))
	future := writePruneFixture(t, service, env.ID, "cancelled", created, now.Add(time.Hour))
	kept := writePruneFixture(t, service, env.ID, "timed_out", created, now.Add(-2*time.Hour))
	countRemoved := writePruneFixture(t, service, env.ID, "lost", created, now.Add(-3*time.Hour))
	expired := writePruneFixture(t, service, env.ID, "exited", created, now.Add(-8*24*time.Hour))
	running := writePruneFixture(t, service, env.ID, "running", created, time.Time{})
	result, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 3, time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if result != (executionPruneResult{Scanned: 6, Deleted: 2, Retained: 3, Running: 1, Protected: 2}) {
		t.Fatalf("unexpected result: %+v", result)
	}
	for _, record := range []Execution{recent, future, kept, running} {
		got := success[Execution](t, call(t, service, map[string]any{"op": "exec.get", "execution_id": record.ExecutionID}))
		if got.State != record.State || got.Stdout != record.Stdout || string(got.Result) != string(record.Result) {
			t.Fatalf("retained record changed: %+v", got)
		}
	}
	for _, record := range []Execution{countRemoved, expired} {
		failure(t, call(t, service, map[string]any{"op": "exec.get", "execution_id": record.ExecutionID}), "not_found")
	}
	assertActiveState(t, service, env.ID, true)
	failure(t, call(t, service, map[string]any{"op": "env.delete", "env_id": env.ID}), "conflict")
	// Repeated cleanup is idempotent and does not turn running work into lost.
	again, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 3, time.Hour), now)
	if err != nil || again.Deleted != 0 || again.Running != 1 {
		t.Fatalf("repeated prune: %+v %v", again, err)
	}
}

func TestExecutionPruneGraceMayExceedLimitAndUsesFinishTime(t *testing.T) {
	service := openTestService(t, t.TempDir())
	env := createTestEnvironment(t, service, "grace")
	now := time.Now().UTC()
	for _, age := range []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 2 * time.Hour} {
		writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-age))
	}
	result, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 1, time.Hour), now)
	if err != nil || result.Deleted != 1 || result.Retained != 3 || result.Protected != 3 {
		t.Fatalf("grace did not override count: %+v %v", result, err)
	}
	// A task lost on manager restart is newly finished and receives the same grace.
	running := writePruneFixture(t, service, env.ID, "running", now.Add(-30*24*time.Hour), time.Time{})
	service = openTestService(t, service.root)
	result, err = service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 1, time.Hour), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	got := success[Execution](t, call(t, service, map[string]any{"op": "exec.get", "execution_id": running.ExecutionID}))
	if got.State != "lost" || got.FinishedAt == nil || result.Protected < 3 {
		t.Fatalf("restart-lost was not protected: %+v %+v", got, result)
	}
}

func TestExecutionPruneAgeAppliesBelowCountAndStableTie(t *testing.T) {
	service := openTestService(t, t.TempDir())
	env := createTestEnvironment(t, service, "age")
	now := time.Now().UTC()
	expired := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
	result, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 500, time.Hour), now)
	if err != nil || result.Deleted != 1 {
		t.Fatalf("expiry below count: %+v %v", result, err)
	}
	failure(t, call(t, service, map[string]any{"op": "exec.get", "execution_id": expired.ExecutionID}), "not_found")
	ids := make([]string, 0, 3)
	for range 3 {
		record := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-2*time.Hour))
		ids = append(ids, record.ExecutionID)
	}
	sort.Strings(ids)
	result, err = service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 1, time.Hour), now)
	if err != nil || result.Deleted != 2 {
		t.Fatalf("tie handling: %+v %v", result, err)
	}
	success[Execution](t, call(t, service, map[string]any{"op": "exec.get", "execution_id": ids[2]}))
}

func TestExecutionPruneSkipsCorruptHistoryAndUnknownContents(t *testing.T) {
	service := openTestService(t, t.TempDir())
	env := createTestEnvironment(t, service, "corrupt")
	now := time.Now().UTC()
	broken := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
	extra := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
	missing := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
	writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
	parent := filepath.Join(service.root, "executions")
	if err := os.WriteFile(filepath.Join(parent, broken.ExecutionID, "terminal.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(parent, extra.ExecutionID, "keep.txt")
	if err := os.WriteFile(unknown, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(parent, missing.ExecutionID, "initial.json")); err != nil {
		t.Fatal(err)
	}
	result, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 1, time.Hour), now)
	if err != nil || result.SkippedInvalid != 3 || result.Deleted != 1 {
		t.Fatalf("corrupt history handling: %+v %v", result, err)
	}
	if data, err := os.ReadFile(unknown); err != nil || string(data) != "keep" {
		t.Fatalf("unknown content removed: %q %v", data, err)
	}
	failure(t, call(t, service, map[string]any{"op": "exec.get", "execution_id": broken.ExecutionID}), "corrupt_metadata")
}

func TestExecutionPruneResumesPartialCleanupWithoutTouchingOtherStaging(t *testing.T) {
	service := openTestService(t, t.TempDir())
	env := createTestEnvironment(t, service, "resume")
	now := time.Now().UTC()
	old := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
	kept := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-time.Minute))
	parent := filepath.Join(service.root, "executions")
	stage := filepath.Join(parent, executionPruneStage)
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(parent, old.ExecutionID), filepath.Join(stage, old.ExecutionID)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stage, old.ExecutionID, "initial.json")); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(parent, ".pending-something-else")
	if err := os.Mkdir(other, 0700); err != nil {
		t.Fatal(err)
	}
	service = openTestService(t, service.root)
	result, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 500, time.Hour), now)
	if err != nil || result.ResumedDeleted != 1 || result.Deleted != 0 || result.Retained != 1 {
		t.Fatalf("resume failed: %+v %v", result, err)
	}
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prune stage remains: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("unrelated stage removed", err)
	}
	success[Execution](t, call(t, service, map[string]any{"op": "exec.get", "execution_id": kept.ExecutionID}))
}

func TestExecutionPruneRejectsUnsafeStagingBeforeDeletion(t *testing.T) {
	service := openTestService(t, t.TempDir())
	env := createTestEnvironment(t, service, "unsafe-stage")
	now := time.Now().UTC()
	old := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
	stage := filepath.Join(service.root, "executions", executionPruneStage)
	if err := os.WriteFile(stage, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 1, time.Hour), now)
	var explicit *apiError
	if !errors.As(err, &explicit) || explicit.Code != "unsafe_path" {
		t.Fatalf("unsafe stage accepted: %v", err)
	}
	success[Execution](t, call(t, service, map[string]any{"op": "exec.get", "execution_id": old.ExecutionID}))
}

func TestExecutionPruneProtocolBoundsAndExplicitOptIn(t *testing.T) {
	service := openTestService(t, t.TempDir())
	env := createTestEnvironment(t, service, "explicit")
	now := time.Now().UTC()
	old := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
	service = openTestService(t, service.root)
	success[Execution](t, call(t, service, map[string]any{"op": "exec.get", "execution_id": old.ExecutionID}))
	for _, override := range []map[string]any{
		{"max_age_ms": nil}, {"max_records": nil}, {"min_age_ms": nil},
		{"max_age_ms": 0}, {"max_age_ms": int64(366*24*time.Hour/time.Millisecond) + 1},
		{"max_records": 0}, {"max_records": 100001}, {"min_age_ms": -1},
		{"min_age_ms": int64(8 * 24 * time.Hour / time.Millisecond)}, {"env_id": env.ID},
	} {
		req := map[string]any{"op": "exec.prune", "max_age_ms": int64(7 * 24 * time.Hour / time.Millisecond), "max_records": 500, "min_age_ms": int64(time.Hour / time.Millisecond)}
		for key, value := range override {
			req[key] = value
		}
		failure(t, call(t, service, req), "invalid_arguments")
		success[Execution](t, call(t, service, map[string]any{"op": "exec.get", "execution_id": old.ExecutionID}))
	}
	result := success[executionPruneResult](t, call(t, service, map[string]any{
		"op": "exec.prune", "max_age_ms": int64(7 * 24 * time.Hour / time.Millisecond), "max_records": 500, "min_age_ms": int64(time.Hour / time.Millisecond),
	}))
	if result.Deleted != 1 {
		t.Fatalf("explicit prune not routed: %+v", result)
	}
}

func TestExecutionPruneDoesNotFollowRecordOrStagingLinks(t *testing.T) {
	for _, inStage := range []bool{false, true} {
		t.Run(map[bool]string{false: "record", true: "staging"}[inStage], func(t *testing.T) {
			service := openTestService(t, t.TempDir())
			env := createTestEnvironment(t, service, "links")
			now := time.Now().UTC()
			old := writePruneFixture(t, service, env.ID, "exited", now.Add(-30*24*time.Hour), now.Add(-8*24*time.Hour))
			outside := t.TempDir()
			sentinel := filepath.Join(outside, "sentinel")
			if err := os.WriteFile(sentinel, []byte("do not touch"), 0600); err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(service.root, "executions")
			if inStage {
				parent = filepath.Join(parent, executionPruneStage)
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
			}
			link := filepath.Join(parent, "exec_00000000000000000000000000000000")
			if err := os.Symlink(outside, link); err != nil {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			result, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 1, time.Hour), now)
			if inStage {
				var explicit *apiError
				if !errors.As(err, &explicit) || explicit.Code != "unsafe_path" {
					t.Fatalf("staging link accepted: %+v %v", result, err)
				}
				success[Execution](t, call(t, service, map[string]any{"op": "exec.get", "execution_id": old.ExecutionID}))
			} else if err != nil || result.SkippedInvalid != 1 || result.Deleted != 1 {
				t.Fatalf("record link handling: %+v %v", result, err)
			}
			if data, err := os.ReadFile(sentinel); err != nil || string(data) != "do not touch" {
				t.Fatalf("link target changed: %q %v", data, err)
			}
			if _, err := os.Lstat(link); err != nil {
				t.Fatal("link itself was removed", err)
			}
		})
	}
}

func TestExecutionPruneValidatesWholeStageBeforeRemovingAnyFiles(t *testing.T) {
	service := openTestService(t, t.TempDir())
	parent := filepath.Join(service.root, "executions")
	stage := filepath.Join(parent, executionPruneStage)
	directory := filepath.Join(stage, "exec_00000000000000000000000000000000")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(directory, "terminal.json")
	if err := os.WriteFile(file, []byte("partial cleanup remnant"), 0600); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(stage, "unexpected-directory")
	if err := os.Mkdir(unknown, 0700); err != nil {
		t.Fatal(err)
	}
	_, err := service.pruneExecutionsAt(prunePolicy(7*24*time.Hour, 1, time.Hour), time.Now().UTC())
	var explicit *apiError
	if !errors.As(err, &explicit) || explicit.Code != "corrupt_metadata" {
		t.Fatalf("unknown stage accepted: %v", err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "partial cleanup remnant" {
		t.Fatalf("stage was partially removed before validation: %q %v", data, err)
	}
}

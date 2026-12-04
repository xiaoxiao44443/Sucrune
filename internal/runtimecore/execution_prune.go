package runtimecore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"sucrune/internal/storagefs"
)

const executionPruneStage = ".pending-prune-history"

type executionPruneResult struct {
	Scanned        int `json:"scanned"`
	Deleted        int `json:"deleted"`
	Retained       int `json:"retained"`
	Running        int `json:"running"`
	Protected      int `json:"protected"`
	SkippedInvalid int `json:"skipped_invalid"`
	ResumedDeleted int `json:"resumed_deleted"`
}

// Pruning is an explicit host policy, never part of Open. The manager lock keeps
// create/finish/read operations out of the selection and publication interval.
func (s *Service) pruneExecutions(req request) (executionPruneResult, error) {
	return s.pruneExecutionsAt(req, time.Now().UTC())
}

func (s *Service) pruneExecutionsAt(req request, now time.Time) (executionPruneResult, error) {
	var result executionPruneResult
	const maximumAgeMillis = int64(366 * 24 * time.Hour / time.Millisecond)
	if req.EnvID != "" || req.MaxAgeMillis == nil || req.MaxRecords == nil || req.MinAgeMillis == nil ||
		*req.MaxAgeMillis <= 0 || *req.MaxAgeMillis > maximumAgeMillis ||
		*req.MaxRecords < 1 || *req.MaxRecords > 100_000 ||
		*req.MinAgeMillis < 0 || *req.MinAgeMillis > *req.MaxAgeMillis {
		return result, problem("invalid_arguments", "exec.prune requires max_age_ms in 1..31622400000, max_records in 1..100000 and min_age_ms in 0..max_age_ms")
	}
	parent, err := s.executionRoot()
	if err != nil {
		return result, err
	}
	// A previous call may have committed removals but died during physical
	// cleanup. Only our exact staging directory is eligible for this cleanup.
	result.ResumedDeleted, err = removeExecutionPruneStage(parent)
	if err != nil {
		return result, err
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return result, err
	}
	// Sorting only needs identity and finish time. Do not retain thousands of
	// historical stdout/stderr or request/result payloads during maintenance.
	type candidate struct {
		id       string
		finished time.Time
	}
	terminal := make([]candidate, 0)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pending-") {
			continue
		}
		result.Scanned++
		if !executionID.MatchString(entry.Name()) {
			result.SkippedInvalid++
			continue
		}
		record, err := s.getExecution(entry.Name())
		if err == nil && terminalState(record.State) {
			_, err = executionPruneFiles(filepath.Join(parent, record.ExecutionID))
		}
		if err != nil {
			var explicit *apiError
			if errors.Is(err, os.ErrNotExist) || (errors.As(err, &explicit) && (explicit.Code == "corrupt_metadata" || explicit.Code == "unsafe_path")) {
				result.SkippedInvalid++
				continue
			}
			return result, err
		}
		if record.State == "running" {
			result.Running++
			continue
		}
		terminal = append(terminal, candidate{record.ExecutionID, *record.FinishedAt})
	}
	// Finish time, rather than creation time, protects a recently completed
	// long-running task. Future timestamps are also protected after clock rollback.
	sort.Slice(terminal, func(i, j int) bool {
		if terminal[i].finished.Equal(terminal[j].finished) {
			return terminal[i].id > terminal[j].id
		}
		return terminal[i].finished.After(terminal[j].finished)
	})
	protectedAfter := now.Add(-time.Duration(*req.MinAgeMillis) * time.Millisecond)
	expiredBefore := now.Add(-time.Duration(*req.MaxAgeMillis) * time.Millisecond)
	selected := make([]string, 0)
	for index, record := range terminal {
		if !record.finished.Before(protectedAfter) {
			result.Protected++
			continue
		}
		if record.finished.Before(expiredBefore) || int64(index) >= *req.MaxRecords {
			selected = append(selected, record.id)
		}
	}
	result.Retained = len(terminal) - len(selected)
	if len(selected) == 0 {
		return result, nil
	}
	stage := filepath.Join(parent, executionPruneStage)
	if err := os.Mkdir(stage, 0700); err != nil {
		return result, err
	}
	for _, id := range selected {
		// Move complete directories before erasing any file. Open/get/list can
		// never observe a partially erased public record after interruption.
		if err := storagefs.RenameDirectory(filepath.Join(parent, id), filepath.Join(stage, id)); err != nil {
			return result, err
		}
		result.Deleted++
	}
	_, err = removeExecutionPruneStage(parent)
	return result, err
}

// Never recursively erase an unexpected tree or follow a link. A record normally
// has initial.json/terminal.json plus possible atomic-write remnants. Partial
// cleanup may leave either file absent, so this is a shape check, not a JSON read.
func executionPruneFiles(directory string) ([]string, error) {
	if err := realDirectory(directory); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if name != "initial.json" && name != "terminal.json" && !strings.HasPrefix(name, ".pending-file-") {
			return nil, problem("corrupt_metadata", fmt.Sprintf("unexpected execution file %q", name))
		}
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, problem("unsafe_path", "execution prune requires regular files")
		}
		names = append(names, name)
	}
	return names, nil
}

func removeExecutionPruneStage(parent string) (int, error) {
	stage := filepath.Join(parent, executionPruneStage)
	if err := realDirectory(stage); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	entries, err := os.ReadDir(stage)
	if err != nil {
		return 0, err
	}
	type removal struct {
		directory string
		files     []string
	}
	removals := make([]removal, 0, len(entries))
	for _, entry := range entries {
		if !executionID.MatchString(entry.Name()) {
			return 0, problem("corrupt_metadata", "unexpected execution prune staging entry")
		}
		directory := filepath.Join(stage, entry.Name())
		files, err := executionPruneFiles(directory)
		if err != nil {
			return 0, err
		}
		removals = append(removals, removal{directory, files})
	}
	// This also covers a previous call that stopped before syncing its renames.
	// Persist both directory entries before erasing any detached record's files.
	if err := syncDirectory(stage); err != nil {
		return 0, err
	}
	if err := syncDirectory(parent); err != nil {
		return 0, err
	}
	for index, item := range removals {
		for _, name := range item.files {
			if err := os.Remove(filepath.Join(item.directory, name)); err != nil {
				return index, err
			}
		}
		if err := os.Remove(item.directory); err != nil {
			return index, err
		}
	}
	if err := os.Remove(stage); err != nil {
		return len(removals), err
	}
	return len(removals), syncDirectory(parent)
}

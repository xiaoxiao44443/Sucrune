package runtimecore

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// A restart validates every durable record before changing any running state.
// Terminal payloads are not needed after validation. Keep only the records to
// recover, rather than retaining and sorting all historical stdout and metadata.
// The read path deliberately remains the same as exec.get/list, including its
// directory, bounded-file, strict JSON and initial/terminal consistency checks.
func (s *Service) runningExecutionsForRestart() ([]Execution, error) {
	parent, err := s.executionRoot()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil, err
	}
	running := make([]Execution, 0)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pending-") {
			continue
		}
		if !executionID.MatchString(entry.Name()) {
			return nil, problem("corrupt_metadata", fmt.Sprintf("unexpected execution entry %q", entry.Name()))
		}
		record, err := s.getExecution(entry.Name())
		if err != nil {
			return nil, err
		}
		if record.State == "running" {
			running = append(running, record)
		}
	}
	// Keep the old recovery order, including its execution-ID tiebreaker.
	sort.Slice(running, func(i, j int) bool {
		if running[i].CreatedAt.Equal(running[j].CreatedAt) {
			return running[i].ExecutionID < running[j].ExecutionID
		}
		return running[i].CreatedAt.Before(running[j].CreatedAt)
	})
	return running, nil
}

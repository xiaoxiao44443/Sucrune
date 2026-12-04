package runtimecore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A synthetic history comparable in record count to a long-used manager.
// Setup bypasses durable commits so the benchmark measures reopening, not fixture fsync.
func writeStartupHistory(tb testing.TB, root, envID string, count int) {
	tb.Helper()
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < count; i++ {
		created := stamp.Add(time.Duration(count-i) * time.Second)
		finished := created.Add(time.Second)
		zero := 0
		metadata, _ := json.Marshal(map[string]string{"kind": "shell", "script": strings.Repeat("echo fixture; ", 80)})
		record := Execution{SchemaVersion: 1, ExecutionID: fmt.Sprintf("exec_%032x", i), EnvID: envID,
			State: "running", CreatedAt: created, Request: metadata}
		directory := filepath.Join(root, "executions", record.ExecutionID)
		if err := os.Mkdir(directory, 0700); err != nil {
			tb.Fatal(err)
		}
		for _, file := range []string{"initial.json", "terminal.json"} {
			if file == "terminal.json" {
				record.State, record.FinishedAt, record.ExitCode = "exited", &finished, &zero
				record.Stdout = strings.Repeat("fixture output\n", 240)
				record.Result = json.RawMessage(`{"status":"exited","exit_code":0}`)
			}
			data, err := json.Marshal(record)
			if err != nil {
				tb.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, file), data, 0600); err != nil {
				tb.Fatal(err)
			}
		}
	}
}

func BenchmarkOpenStartupHistory(b *testing.B) {
	for _, count := range []int{0, 3500} {
		b.Run(fmt.Sprintf("records_%d", count), func(b *testing.B) {
			root := b.TempDir()
			service, err := Open(root)
			if err != nil {
				b.Fatal(err)
			}
			env, err := service.catalog.Create("startup-history-fixture", "")
			if err != nil {
				b.Fatal(err)
			}
			writeStartupHistory(b, root, env.ID, count)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				manager, err := Open(root)
				if err != nil {
					b.Fatal(err)
				}
				if len(manager.activeExecutions) != 0 {
					b.Fatal("terminal fixture became active")
				}
			}
		})
	}
}

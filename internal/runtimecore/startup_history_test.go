package runtimecore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRestartScanMatchesRecoveryOrderAndPreservesTerminalHistory(t *testing.T) {
	root := t.TempDir()
	service := openTestService(t, root)
	env := createTestEnvironment(t, service, "restart-order")
	writeStartupHistory(t, root, env.ID, 12)
	for _, id := range []string{"exec_00000000000000000000000000000000", "exec_00000000000000000000000000000004", "exec_0000000000000000000000000000000b"} {
		if err := os.Remove(filepath.Join(root, "executions", id, "terminal.json")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "executions", ".pending-incomplete"), 0700); err != nil {
		t.Fatal(err)
	}
	all, err := service.listExecutions("")
	if err != nil {
		t.Fatal(err)
	}
	want := make([]Execution, 0)
	terminal := make(map[string][]byte)
	for _, record := range all {
		if record.State == "running" {
			want = append(want, record)
		} else {
			file := filepath.Join(root, "executions", record.ExecutionID, "terminal.json")
			terminal[file], err = os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := service.runningExecutionsForRestart()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("restart order differs: got %v, want %v, error %v", got, want, err)
	}
	reopened := openTestService(t, root)
	if len(reopened.activeExecutions) != 0 {
		t.Fatal("restart retained active ownership")
	}
	for _, record := range want {
		result, err := reopened.getExecution(record.ExecutionID)
		if err != nil || result.State != "lost" {
			t.Fatalf("record was not recovered: %v %v", result, err)
		}
	}
	for file, original := range terminal {
		data, err := os.ReadFile(file)
		if err != nil || string(data) != string(original) {
			t.Fatalf("terminal history was rewritten: %s", file)
		}
	}
}

func TestRestartScanValidatesAllHistoryBeforeRecovery(t *testing.T) {
	root := t.TempDir()
	service := openTestService(t, root)
	env := createTestEnvironment(t, service, "restart-validation")
	writeStartupHistory(t, root, env.ID, 12)
	runningTerminal := filepath.Join(root, "executions", "exec_00000000000000000000000000000000", "terminal.json")
	if err := os.Remove(runningTerminal); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(root, "executions", "exec_0000000000000000000000000000000b", "terminal.json")
	if err := os.WriteFile(broken, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("corrupt terminal history was ignored")
	}
	if _, err := os.Stat(runningTerminal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restart changed a running record before validating all history: %v", err)
	}
}

func TestReadExecutionStillValidatesDecodedMetadata(t *testing.T) {
	for _, field := range []string{"request", "result"} {
		for _, item := range []struct {
			name, value string
			valid       bool
		}{
			{"object", `{"nested":[1,true,null,{"text":"\\u4f60"}]}`, true},
			{"empty_object", `{}`, true},
			{"null", `null`, false},
			{"array", `[]`, false},
			{"string", `"{}"`, false},
			{"number", `42`, false},
			{"boolean", `true`, false},
			{"invalid_syntax", `{"key":}`, false},
			{"too_large", `{"text":"` + strings.Repeat("x", MaxMetadataBytes) + `"}`, false},
		} {
			t.Run(field+"/"+item.name, func(t *testing.T) {
				id := "exec_00000000000000000000000000000000"
				record := Execution{SchemaVersion: 1, ExecutionID: id, EnvID: "env_00000000000000000000000000000000", State: "running", CreatedAt: time.Now().UTC()}
				data, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				data = append(data[:len(data)-1], []byte(`,"`+field+`":`+item.value+`}`)...)
				file := filepath.Join(t.TempDir(), "record.json")
				if err := os.WriteFile(file, data, 0600); err != nil {
					t.Fatal(err)
				}
				_, err = readExecution(file, id)
				if (err == nil) != item.valid {
					t.Fatalf("validation=%v, want %v: %v", err == nil, item.valid, err)
				}
			})
		}
	}
}

func TestValidateStandaloneMetadataStillChecksJSONSyntax(t *testing.T) {
	for _, raw := range []string{`{`, `{"key":}`, `{} {}`, "{\ninvalid}"} {
		if err := validateObject(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted malformed standalone metadata %q", raw)
		}
	}
}

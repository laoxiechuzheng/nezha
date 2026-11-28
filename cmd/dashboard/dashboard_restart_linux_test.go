//go:build linux && !agentcompat

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const dashboardReexecTestMarker = "NEZHA_TEST_DASHBOARD_REEXEC"

type dashboardReexecTestState struct {
	PID  int
	Cwd  string
	Args []string
	Env  []string
}

func TestDashboardReexecKeepsProcessIDArgsEnvAndCwd(t *testing.T) {
	cwd := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestDashboardReexecChild$", "--", "argument with spaces", "-db=relative.sqlite")
	cmd.Args[0] = "original-dashboard-argv0"
	cmd.Dir = cwd
	// 测试只传合成环境，避免保存或输出真实环境变量。
	cmd.Env = []string{dashboardReexecTestMarker + "=1", "NEZHA_TEST_VALUE=one two"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("self-exec helper: %v (%s)", err, out)
	}
	if strings.Count(string(out), "reexec-once") != 1 {
		t.Fatalf("unexpected reexec output: %s", out)
	}
	if _, err := os.Stat(filepath.Join(cwd, "startup-count-2")); err != nil {
		t.Fatalf("second startup did not complete: %v", err)
	}
}

func TestDashboardReexecChild(t *testing.T) {
	if os.Getenv(dashboardReexecTestMarker) != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	current := dashboardReexecTestState{PID: os.Getpid(), Cwd: cwd, Args: os.Args, Env: os.Environ()}
	const stateFile = "startup-count-1"
	data, err := os.ReadFile(stateFile)
	switch {
	case os.IsNotExist(err):
		data, err = json.Marshal(current)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stateFile, data, 0o600); err != nil {
			t.Fatal(err)
		}
		restart, err := prepareDashboardRestart()
		if err != nil || restart == nil {
			t.Fatalf("Linux restart available = %v, error = %v", restart != nil, err)
		}
		t.Fatalf("Linux exec returned: %v", restart())
	case err != nil:
		t.Fatal(err)
	default:
		var prior dashboardReexecTestState
		if err := json.Unmarshal(data, &prior); err != nil {
			t.Fatal(err)
		}
		if current.PID != prior.PID || current.Cwd != prior.Cwd || !slices.Equal(current.Args, prior.Args) || !slices.Equal(current.Env, prior.Env) {
			t.Fatalf("reexec changed process state: before %+v, after %+v", prior, current)
		}
		if err := os.WriteFile("startup-count-2", []byte(strconv.Itoa(current.PID)), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Stdout.WriteString("reexec-once\n")
	}
}

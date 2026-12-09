//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/supervisor"
)

// Test-only subprocesses are absent from the shipped artexd executable. They
// launch only sleep(1); no firewall/configuration/network operations occur.
func TestNativeSupervisorHelper(t *testing.T) {
	mode := os.Getenv("ARTEX_TEST_HELPER")
	if mode == "" {
		return
	}
	self, _ := os.Executable()
	path := os.Getenv("ARTEX_TEST_PIDS")
	if mode == "parent" {
		_, err := startWorker(context.Background(), self, []string{"-test.run=^TestNativeSupervisorHelper$"}, helperEnvironment("parent-death", path))
		if err != nil {
			os.Exit(80)
		}
		for i := 0; i < 200; i++ {
			data, e := os.ReadFile(path)
			var pids []int
			if e == nil && json.Unmarshal(data, &pids) == nil && len(pids) == 2 {
				os.Exit(0)
			}
			time.Sleep(10 * time.Millisecond)
		}
		os.Exit(81)
	}
	progress, err := supervisedChild()
	if err != nil {
		os.Exit(82)
	}
	defer progress.close()
	descendant := exec.Command("/bin/sleep", "60")
	descendant.Stdout, descendant.Stderr = io.Discard, io.Discard
	if descendant.Start() != nil {
		os.Exit(83)
	}
	pids, _ := json.Marshal([]int{os.Getpid(), descendant.Process.Pid})
	if os.WriteFile(path, pids, 0600) != nil {
		os.Exit(84)
	}
	progress.beat('i')
	progress.beat('e')
	if mode == "exit" {
		os.Exit(0)
	}
	for {
		if mode == "parent-death" {
			progress.beat('i')
			progress.beat('e')
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func helperEnvironment(mode, path string) []string {
	return []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C", "GOMEMLIMIT=64MiB", "ARTEX_SUPERVISED=1", "ARTEX_TEST_HELPER=" + mode, "ARTEX_TEST_PIDS=" + path}
}

func nativeFixture(t *testing.T) (string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("isolated native root laboratory required")
	}
	directory, err := os.MkdirTemp("/root", ".artex-supervisor-test-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "pids.json")
	t.Cleanup(func() { os.Remove(path); os.Remove(directory) })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return self, path
}

func assertProcessesStopped(t *testing.T, path string) {
	t.Helper()
	if !trusted("/bin/ps") {
		t.Fatal("native_ps_untrusted")
	}
	data, err := os.ReadFile(path)
	var pids []int
	if err != nil || json.Unmarshal(data, &pids) != nil || len(pids) != 2 {
		t.Fatal("process_proof_missing")
	}
	for _, pid := range pids {
		if pid <= 1 {
			t.Fatal("invalid_test_pid")
		}
		stopped := false
		for i := 0; i < 100; i++ {
			out, e := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "stat=").Output()
			status := strings.TrimSpace(string(out))
			var exit *exec.ExitError
			if errors.As(e, &exit) && exit.ExitCode() == 1 && status == "" || e == nil && strings.HasPrefix(status, "Z") {
				stopped = true
				break
			}
			if e != nil {
				t.Fatalf("native_process_check_failed: %v", e)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !stopped {
			t.Fatalf("test_process_still_running: %d", pid)
		}
	}
}

func TestNativeWatchdogTerminatesHungGroup(t *testing.T) {
	self, path := nativeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	process, err := startWorker(ctx, self, []string{"-test.run=^TestNativeSupervisorHelper$"}, helperEnvironment("hang", path))
	if err != nil {
		t.Fatal(err)
	}
	if supervisor.Watch(ctx, process, supervisor.Limits{Startup: time.Second, Stalled: 200 * time.Millisecond, Poll: 10 * time.Millisecond}) == nil {
		t.Fatal("hung_worker_not_detected")
	}
	assertProcessesStopped(t, path)
}

func TestNativeLeaderExitStillTerminatesDescendant(t *testing.T) {
	self, path := nativeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	process, err := startWorker(ctx, self, []string{"-test.run=^TestNativeSupervisorHelper$"}, helperEnvironment("exit", path))
	if err != nil {
		t.Fatal(err)
	}
	if supervisor.Watch(ctx, process, supervisor.Limits{Startup: time.Second, Stalled: time.Second, Poll: 10 * time.Millisecond}) == nil {
		t.Fatal("exited_worker_not_detected")
	}
	assertProcessesStopped(t, path)
}

func TestNativeParentDeathTerminatesWorkerAndDescendant(t *testing.T) {
	self, path := nativeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestNativeSupervisorHelper$")
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C", "ARTEX_TEST_HELPER=parent", "ARTEX_TEST_PIDS=" + path}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("parent_fixture_failed: %v %s", err, out)
	}
	assertProcessesStopped(t, path)
}

func TestNativeServiceLockExclusiveAndReusable(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("isolated native root laboratory required")
	}
	first, err := serviceLock()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := serviceLock(); err == nil {
		second.Close()
		t.Fatal("duplicate_supervisor_accepted")
	}
	if first.Close() != nil {
		t.Fatal("lock_release_failed")
	}
	third, err := serviceLock()
	if err != nil {
		t.Fatal("released_lock_not_reusable")
	}
	third.Close()
}

//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/localinput"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func readSettings() ([]byte, error) {
	if _, err := os.Lstat(ConfigPath); errors.Is(err, os.ErrNotExist) {
		return nil, ErrDisabled
	}
	return localinput.ReadRootFile(ConfigPath, 128*1024)
}

type limitedOutput struct {
	bytes.Buffer
	overflow bool
}

func (b *limitedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 8192 {
		b.overflow = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}
func command(ctx context.Context, binary string, args ...string) (string, error) {
	if _, err := localinput.HashRootFile(binary); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	var output limitedOutput
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil || ctx.Err() != nil || output.overflow {
		return "", ErrGate
	}
	return strings.TrimSpace(output.String()), nil
}
func checkedProcess(ctx context.Context, pidPath, binary, binaryHash string) (string, []string, error) {
	if actual, e := localinput.HashRootFile(binary); e != nil || actual != binaryHash {
		return "", nil, ErrGate
	}
	data, err := localinput.ReadRootFile(pidPath, 32)
	if err != nil {
		return "", nil, err
	}
	pid, e := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 31)
	if e != nil || pid < 2 {
		return "", nil, ErrGate
	}
	actual, err := command(ctx, "/sbin/sysctl", "-n", fmt.Sprintf("kern.proc.pathname.%d", pid))
	if err != nil || actual != binary {
		return "", nil, ErrGate
	}
	output, err := command(ctx, "/bin/ps", "-ww", "-p", strconv.FormatUint(pid, 10), "-o", "uid=", "-o", "pid=", "-o", "lstart=", "-o", "args=")
	fields := strings.Fields(output)
	if err != nil || len(fields) < 8 || fields[0] != "0" || fields[1] != strconv.FormatUint(pid, 10) || fields[7] != binary {
		return "", nil, ErrGate
	}
	// PID plus kernel-observed start time and executable hash identify a real
	// process incarnation. Neither event JSON nor a random load nonce supplies it.
	return "boot-" + digest([]any{fields[:7], binaryHash}), fields[7:], nil
}
func checkNative(ctx context.Context, s Settings, configurationHash string) health {
	h := health{State: "sensor_activation_gate_not_passed", At: time.Now().UTC()}
	fail := func(state string) health { h.State = state; h.Sources = nil; h.Bindings = nil; return h }
	current, err := readSettings()
	if err != nil || digest(string(current)) != configurationHash {
		return fail("sensor_configuration_changed")
	}
	if _, err = ParseSettings(current, h.At); err != nil {
		return h
	}
	if hash, e := localinput.HashRootFile("/var/db/pkg/local.sqlite"); e != nil || hash != s.Approval.PackageDBSHA256 {
		return fail("sensor_installed_packages_changed")
	}
	abi, e := syscall.SysctlUint32("kern.osreldate")
	if e != nil || uint64(abi) != s.Approval.ABI {
		return fail("sensor_abi_incompatible")
	}
	for _, item := range []struct{ name, version string }{{"suricata", s.Approval.EngineVersion}, {"pfSense-pkg-suricata", s.Approval.GUIPackageVersion}} {
		out, e := command(ctx, "/usr/local/sbin/pkg", "query", "%n %v", item.name)
		if e != nil || out != item.name+" "+item.version {
			return fail("sensor_official_package_mismatch")
		}
	}
	physicalText, e := command(ctx, "/sbin/sysctl", "-n", "hw.physmem")
	physical, physicalErr := strconv.ParseUint(physicalText, 10, 64)
	free, f := syscall.SysctlUint32("vm.stats.vm.v_free_count")
	inactive, i := syscall.SysctlUint32("vm.stats.vm.v_inactive_count")
	pages, z := syscall.SysctlUint32("hw.pagesize")
	var disk syscall.Statfs_t
	if e != nil || physicalErr != nil || f != nil || i != nil || z != nil || syscall.Statfs("/var/log", &disk) != nil || physical/1048576 < s.Approval.MinPhysicalMiB || (uint64(free)+uint64(inactive))*uint64(pages)/1048576 < s.Approval.MinAvailableMiB || uint64(disk.Bavail)*uint64(disk.Bsize)/1048576 < s.Approval.MinDiskMiB {
		return fail("sensor_resources_not_approved")
	}
	b := s.Bindings
	if _, args, e := checkedProcess(ctx, b.PIDPath, b.Binary, b.BinarySHA256); e != nil || digest(strings.Join(args, "\x00")) != b.ArgsSHA256 {
		return fail("dhcp_producer_untrusted")
	}
	leases, e := localinput.ReadRootFile(b.Path, 8*1024*1024)
	if e != nil {
		return fail("dhcp_snapshot_untrusted")
	}
	h.Bindings, e = ParseLeases(b.Kind, leases, h.At)
	if e != nil {
		return fail("dhcp_snapshot_invalid")
	}
	for _, src := range s.Sources {
		for file, expected := range src.RuleFiles {
			if hash, e := localinput.HashRootFile(file); e != nil || hash != expected {
				return fail("sensor_reviewed_rules_changed")
			}
		}
		yaml := fmt.Sprintf("/usr/local/etc/suricata/suricata_%d_%s/suricata.yaml", src.UUID, src.RealInterface)
		if hash, e := localinput.HashRootFile(yaml); e != nil || hash != src.YAMLHash {
			return fail("sensor_reviewed_yaml_changed")
		}
		pid := fmt.Sprintf("/var/run/suricata_%s%d.pid", src.RealInterface, src.UUID)
		boot, args, e := checkedProcess(ctx, pid, "/usr/local/bin/suricata", s.Approval.EngineSHA256)
		expected := []string{"/usr/local/bin/suricata", "-i", src.RealInterface, "-D", "-c", yaml, "--pidfile", pid}
		if len(args) == len(expected)+1 && args[len(args)-1] == "-vv" {
			args = args[:len(args)-1]
		}
		if e != nil || strings.Join(args, "\x00") != strings.Join(expected, "\x00") {
			return fail("sensor_passive_producer_untrusted")
		}
		h.Sources = append(h.Sources, verifiedSource{src, eve.Channel{CollectorID: CollectorID, SensorBootID: boot, InterfaceID: src.Interface}, fmt.Sprintf("/var/log/suricata/suricata_%s%d/eve.json", src.RealInterface, src.UUID)})
	}
	h.State = "sensor_checked"
	return h
}

// SPDX-License-Identifier: AGPL-3.0-only
package offlineinstall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

type Facts struct {
	GEOMXML                             []byte
	KernelDisks, Mounts, Swap, BootRoot string
}
type Disk struct {
	Name                string `json:"name"`
	Serial              string `json:"serial"`
	MediaBytes          uint64 `json:"mediaBytes"`
	SectorBytes         uint64 `json:"sectorBytes"`
	UnconsumedWholeDisk bool   `json:"unconsumedWholeDisk"`
	Reason              string `json:"reason"`
}
type Inventory struct {
	SchemaVersion    int    `json:"schemaVersion"`
	SnapshotSHA256   string `json:"snapshotSha256"`
	RootProvider     string `json:"rootProvider"`
	Disks            []Disk `json:"disks"`
	CanWrite         bool   `json:"canWrite"`
	ZeroStateUnknown bool   `json:"zeroStateUnknown"`
	validated        bool
	candidates       map[string]Disk
	snapshot, root   string
}
type Source struct {
	BuildID     string `json:"buildId"`
	ImageSHA256 string `json:"imageSha256"`
	TreeSHA256  string `json:"treeSha256"`
	ImageBytes  uint64 `json:"imageBytes"`
}
type Plan struct {
	SchemaVersion           int    `json:"schemaVersion"`
	Purpose                 string `json:"purpose"`
	Disk                    Disk   `json:"disk"`
	Source                  Source `json:"source"`
	SnapshotSHA256          string `json:"snapshotSha256"`
	RootProvider            string `json:"rootProvider"`
	CanWrite                bool   `json:"canWrite"`
	SourceIntegrityVerified bool   `json:"sourceIntegrityVerified"`
	ZeroStateUnknown        bool   `json:"zeroStateUnknown"`
	PlanSHA256              string `json:"planSha256"`
	FutureConfirmation      string `json:"futureConfirmation"`
}

var diskPattern = regexp.MustCompile(`^(?:ada|da|nda|nvd|vtbd)[0-9]{1,4}$`)
var kernelDiskPattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)
var hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var buildPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

func deviceName(path string) (string, error) {
	if !strings.HasPrefix(path, "/dev/") || !namePattern.MatchString(path[5:]) || strings.Contains(path, "//") {
		return "", ErrInventory
	}
	for _, part := range strings.Split(path[5:], "/") {
		if part == "." || part == ".." {
			return "", ErrInventory
		}
	}
	return path[5:], nil
}
func mountDevices(text string) ([]string, string, error) {
	if len(text) == 0 || len(text) > 256<<10 {
		return nil, "", ErrInventory
	}
	var devices []string
	root := ""
	seen := map[string]bool{}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) > 1024 {
		return nil, "", ErrInventory
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) != 6 || !strings.HasPrefix(f[1], "/") || strings.ContainsAny(f[1], "\\\r\x00") || seen[f[1]] {
			return nil, "", ErrInventory
		}
		seen[f[1]] = true
		if _, e := integer(f[4]); e != nil {
			return nil, "", e
		}
		if _, e := integer(f[5]); e != nil {
			return nil, "", e
		}
		switch f[2] {
		case "devfs", "tmpfs", "procfs", "fdescfs", "linprocfs", "linsysfs":
			if f[1] == "/" {
				return nil, "", ErrInventory
			}
		case "ufs", "cd9660", "msdosfs":
			n, e := deviceName(f[0])
			if e != nil {
				return nil, "", e
			}
			devices = append(devices, n)
			if f[1] == "/" {
				root = n
			}
		default:
			return nil, "", ErrInventory
		}
	}
	if root == "" {
		return nil, "", ErrInventory
	}
	return devices, root, nil
}
func swapDevices(text string) ([]string, error) {
	if len(text) == 0 || len(text) > 64<<10 {
		return nil, ErrInventory
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) > 1025 || strings.Join(strings.Fields(lines[0]), " ") != "Device 1K-blocks Used Avail Capacity" {
		return nil, ErrInventory
	}
	var devices []string
	seen := map[string]bool{}
	for i, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 5 || !regexp.MustCompile(`^[0-9]{1,3}%$`).MatchString(f[4]) {
			return nil, ErrInventory
		}
		for _, v := range f[1:4] {
			if _, e := integer(v); e != nil {
				return nil, e
			}
		}
		if f[0] == "Total" {
			if i != len(lines)-2 || len(devices) < 2 {
				return nil, ErrInventory
			}
			continue
		}
		n, e := deviceName(f[0])
		if e != nil || seen[n] {
			return nil, ErrInventory
		}
		seen[n] = true
		devices = append(devices, n)
	}
	return devices, nil
}

// Inspect validates a complete captured topology and resolves every mounted,
// swap and boot provider to all of its ancestors. Unknown uses fail closed.
// No raw device is opened; absence of consumers does not prove zeroed content.
func Inspect(f Facts) (*Inventory, error) {
	t, err := graph(f.GEOMXML)
	if err != nil {
		return nil, err
	}
	if len(f.KernelDisks) == 0 || len(f.KernelDisks) > 8192 {
		return nil, ErrInventory
	}
	expected := map[string]bool{}
	for _, name := range strings.Fields(f.KernelDisks) {
		if !kernelDiskPattern.MatchString(name) || expected[name] {
			return nil, ErrInventory
		}
		expected[name] = true
	}
	var diskProviders []*provider
	serials := map[string]int{}
	for _, g := range t.geoms {
		if g.class == "DISK" {
			if !expected[g.name] || len(g.providers) != 1 || len(g.parents) != 0 {
				return nil, ErrInventory
			}
			delete(expected, g.name)
			p := t.providers[g.providers[0]]
			if p.name != g.name {
				return nil, ErrInventory
			}
			diskProviders = append(diskProviders, p)
			if p.serial != "" {
				serials[p.serial]++
			}
		}
	}
	if len(expected) != 0 || len(diskProviders) == 0 {
		return nil, ErrInventory
	}
	mounts, root, err := mountDevices(f.Mounts)
	if err != nil {
		return nil, err
	}
	swap, err := swapDevices(f.Swap)
	if err != nil {
		return nil, err
	}
	boot := strings.Split(strings.TrimSpace(f.BootRoot), ":")
	if len(boot) != 2 || (boot[0] != "ufs" && boot[0] != "cd9660") {
		return nil, ErrInventory
	}
	bootName, err := deviceName(boot[1])
	if err != nil || t.names[bootName] == "" || t.names[root] == "" || t.names[bootName] != t.names[root] {
		return nil, ErrInventory
	}
	for _, line := range strings.Split(strings.TrimSpace(f.Mounts), "\n") {
		fields := strings.Fields(line)
		if fields[1] == "/" && fields[2] != boot[0] {
			return nil, ErrInventory
		}
	}
	protected := map[string]bool{}
	var protect func(string) error
	protect = func(id string) error {
		if protected[id] {
			return nil
		}
		p := t.providers[id]
		if p == nil {
			return ErrInventory
		}
		protected[id] = true
		for _, parent := range t.geoms[p.geom].parents {
			if e := protect(parent); e != nil {
				return e
			}
		}
		return nil
	}
	for _, name := range append(append(mounts, swap...), bootName) {
		if protect(t.names[name]) != nil {
			return nil, ErrInventory
		}
	}
	consumed := map[string]bool{}
	for _, g := range t.geoms {
		// DEV creates a device node for an otherwise unused provider. Only
		// this exact passive r0w0e0 leaf is harmless; any open DEV is a use.
		if g.class == "DEV" && (len(g.parents) != 1 || len(g.providers) != 0) {
			return nil, ErrInventory
		}
		for j, parent := range g.parents {
			if g.class != "DEV" || g.parentModes[j] != "r0w0e0" {
				consumed[parent] = true
			}
		}
	}
	encoded, _ := json.Marshal(f)
	digest := sha256.Sum256(encoded)
	i := &Inventory{SchemaVersion: 1, SnapshotSHA256: hex.EncodeToString(digest[:]), RootProvider: root, ZeroStateUnknown: true, validated: true, candidates: map[string]Disk{}, snapshot: hex.EncodeToString(digest[:]), root: root}
	for _, p := range diskProviders {
		d := Disk{Name: p.name, Serial: p.serial, MediaBytes: p.bytes, SectorBytes: p.sector}
		switch {
		case !diskPattern.MatchString(p.name):
			d.Reason = "unsupported_disk_kind"
		case protected[p.id]:
			d.Reason = "boot_mounted_swap_or_source_ancestry"
		case consumed[p.id] || p.mode != "r0w0e0":
			d.Reason = "recognized_consumer_or_open_provider"
		case p.bytes < 8<<30 || p.bytes > 64<<40:
			d.Reason = "unsupported_media_size"
		case p.sector != 512 && p.sector != 4096:
			d.Reason = "unsupported_sector_size"
		case !printableSerial(p.serial):
			d.Reason = "serial_unknown"
		case serials[p.serial] != 1:
			d.Reason = "serial_ambiguous"
		default:
			d.UnconsumedWholeDisk = true
			d.Reason = "whole_disk_without_recognized_consumers_or_partitions"
			i.candidates[d.Name] = d
		}
		i.Disks = append(i.Disks, d)
	}
	sort.Slice(i.Disks, func(a, b int) bool { return i.Disks[a].Name < i.Disks[b].Name })
	return i, nil
}
func printableSerial(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c < 32 || c > 126 {
			return false
		}
	}
	return strings.TrimSpace(s) != ""
}

// MakePlan binds the observed identity and caller's source reference. It does
// not authenticate source bytes or authorize writing. The future writer must
// independently verify the complete payload and recheck a fresh inventory.
func MakePlan(i *Inventory, name string, source Source) (Plan, error) {
	if i == nil || !i.validated || !buildPattern.MatchString(source.BuildID) || !hashPattern.MatchString(source.ImageSHA256) || !hashPattern.MatchString(source.TreeSHA256) || source.ImageBytes != 4<<30 {
		return Plan{}, ErrInventory
	}
	d, ok := i.candidates[name]
	if !ok {
		return Plan{}, ErrInventory
	}
	p := Plan{SchemaVersion: 1, Purpose: "read_only_offline_install_plan", Disk: d, Source: source, SnapshotSHA256: i.snapshot, RootProvider: i.root, ZeroStateUnknown: true}
	data, _ := json.Marshal(p)
	digest := sha256.Sum256(data)
	p.PlanSHA256 = hex.EncodeToString(digest[:])
	p.FutureConfirmation = "ERASE " + p.PlanSHA256
	return p, nil
}
func Revalidate(plan Plan, fresh *Inventory) error {
	next, err := MakePlan(fresh, plan.Disk.Name, plan.Source)
	if err != nil || plan != next {
		return ErrInventory
	}
	return nil
}

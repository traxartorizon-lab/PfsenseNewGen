// SPDX-License-Identifier: AGPL-3.0-only
package offlineinstall

import (
	"fmt"
	"strings"
	"testing"
)

func diskXML(geomID, providerID, name, serial, mode string, size, sector uint64) string {
	return fmt.Sprintf(`<geom id="%s"><class ref="0x1"/><name>%s</name><rank>1</rank><provider id="%s"><geom ref="%s"/><mode>%s</mode><name>%s</name><mediasize>%d</mediasize><sectorsize>%d</sectorsize><stripesize>0</stripesize><stripeoffset>0</stripeoffset><config><ident>%s</ident></config></provider></geom>`, geomID, name, providerID, geomID, mode, name, size, sector, serial)
}
func consumerXML(id, geomID, parent, mode string) string {
	return fmt.Sprintf(`<consumer id="%s"><geom ref="%s"/><provider ref="%s"/><mode>%s</mode></consumer>`, id, geomID, parent, mode)
}
func fixture() Facts {
	disks := diskXML("0x10", "0x11", "cd0", "CD-SOURCE", "r1w0e0", 1<<30, 2048) + diskXML("0x20", "0x21", "da0", "DISK-A", "r0w0e0", 8<<30, 512) + diskXML("0x30", "0x31", "da1", "DISK-B", "r0w0e0", 8<<30, 512)
	dev := `<class id="0x2"><name>DEV</name>`
	for _, v := range [][3]string{{"0x40", "0x41", "0x21"}, {"0x50", "0x51", "0x31"}} {
		dev += fmt.Sprintf(`<geom id="%s"><class ref="0x2"/><name>dev%s</name><rank>2</rank>%s</geom>`, v[0], v[0][2:], consumerXML(v[1], v[0], v[2], "r0w0e0"))
	}
	dev += `</class>`
	vfs := `<class id="0x3"><name>VFS</name><geom id="0x60"><class ref="0x3"/><name>cd9660.cd0</name><rank>2</rank>` + consumerXML("0x61", "0x60", "0x11", "r1w0e0") + `</geom></class>`
	return Facts{GEOMXML: []byte(`<mesh><class id="0x1"><name>DISK</name>` + disks + `</class>` + dev + vfs + `</mesh>`), KernelDisks: "cd0 da0 da1\n", Mounts: "/dev/cd0 / cd9660 ro 0 0\ndevfs /dev devfs rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n", Swap: "Device 1K-blocks Used Avail Capacity\n", BootRoot: "cd9660:/dev/cd0\n"}
}
func source() Source {
	return Source{BuildID: strings.Repeat("a", 32), ImageSHA256: strings.Repeat("b", 64), TreeSHA256: strings.Repeat("c", 64), ImageBytes: 4 << 30}
}
func planFixture(t *testing.T) (Facts, *Inventory, Plan) {
	t.Helper()
	f := fixture()
	i, e := Inspect(f)
	if e != nil {
		t.Fatal(e)
	}
	p, e := MakePlan(i, "da1", source())
	if e != nil {
		t.Fatal(e)
	}
	return f, i, p
}

func TestReadOnlyPlanBindsIdentityButNeverClaimsBlankOrAuthorizesWrite(t *testing.T) {
	_, i, p := planFixture(t)
	if p.CanWrite || p.SourceIntegrityVerified || !p.ZeroStateUnknown || !p.Disk.UnconsumedWholeDisk || p.Disk.Serial != "DISK-B" || p.FutureConfirmation != "ERASE "+p.PlanSHA256 {
		t.Fatal("unsafe plan claims")
	}
	if e := Revalidate(p, i); e != nil {
		t.Fatal(e)
	}
	// Public display fields cannot retarget the sealed observation.
	i.Disks[2].Serial = "forged"
	i.SnapshotSHA256 = strings.Repeat("f", 64)
	i.RootProvider = "da1"
	if e := Revalidate(p, i); e != nil {
		t.Fatal("public display mutation changed trusted selection")
	}
	for _, name := range []string{"cd0", "../da1", "/dev/da1", "da99"} {
		if _, e := MakePlan(i, name, source()); e == nil {
			t.Fatal("unknown or source disk accepted", name)
		}
	}
	p.CanWrite = true
	if Revalidate(p, i) == nil {
		t.Fatal("forged write permission accepted")
	}
}

func TestReadOnlyPlanRefusesRebindingOrTopologyChanges(t *testing.T) {
	f, _, p := planFixture(t)
	for label, edit := range map[string]func(*Facts){
		"serial": func(f *Facts) { f.GEOMXML = []byte(strings.Replace(string(f.GEOMXML), "DISK-B", "DISK-C", 1)) },
		"size":   func(f *Facts) { f.GEOMXML = []byte(strings.ReplaceAll(string(f.GEOMXML), "8589934592", "17179869184")) },
		"sector": func(f *Facts) {
			f.GEOMXML = []byte(strings.ReplaceAll(string(f.GEOMXML), "<sectorsize>512</sectorsize>", "<sectorsize>4096</sectorsize>"))
		},
		"provider_id": func(f *Facts) { f.GEOMXML = []byte(strings.ReplaceAll(string(f.GEOMXML), "0x31", "0x32")) },
	} {
		t.Run(label, func(t *testing.T) {
			changed := f
			edit(&changed)
			fresh, e := Inspect(changed)
			if e == nil && Revalidate(p, fresh) == nil {
				t.Fatal("changed observation retained prior plan")
			}
		})
	}
	i, _ := Inspect(f)
	changed := p
	changed.Source.BuildID = strings.Repeat("d", 32)
	if Revalidate(changed, i) == nil {
		t.Fatal("unbound source replacement accepted")
	}
}

func TestReadOnlyInventoryProtectsMountedSwapAndConsumers(t *testing.T) {
	for label, edit := range map[string]func(*Facts){
		"mounted": func(f *Facts) { f.Mounts += "/dev/da1 /mnt ufs rw 0 0\n" },
		"swap":    func(f *Facts) { f.Swap += "/dev/da1 8388608 0 8388608 0%\n" },
		"open_device": func(f *Facts) {
			f.GEOMXML = []byte(strings.Replace(string(f.GEOMXML), consumerXML("0x51", "0x50", "0x31", "r0w0e0"), consumerXML("0x51", "0x50", "0x31", "r1w0e0"), 1))
		},
		"provider_open": func(f *Facts) {
			old := diskXML("0x30", "0x31", "da1", "DISK-B", "r0w0e0", 8<<30, 512)
			next := diskXML("0x30", "0x31", "da1", "DISK-B", "r0w1e0", 8<<30, 512)
			f.GEOMXML = []byte(strings.Replace(string(f.GEOMXML), old, next, 1))
		},
		"partition": func(f *Facts) {
			child := `<class id="0x4"><name>PART</name><geom id="0x70"><class ref="0x4"/><name>da1</name><rank>2</rank><config><scheme>GPT</scheme></config>` + consumerXML("0x71", "0x70", "0x31", "r0w0e0") + `</geom></class>`
			f.GEOMXML = []byte(strings.Replace(string(f.GEOMXML), "</mesh>", child+"</mesh>", 1))
		},
		"duplicate_serial": func(f *Facts) { f.GEOMXML = []byte(strings.Replace(string(f.GEOMXML), "DISK-A", "DISK-B", 1)) },
		"empty_serial":     func(f *Facts) { f.GEOMXML = []byte(strings.Replace(string(f.GEOMXML), "DISK-B", "", 1)) },
		"small":            func(f *Facts) { f.GEOMXML = []byte(strings.ReplaceAll(string(f.GEOMXML), "8589934592", "4294967296")) },
		"unsupported_sector": func(f *Facts) {
			f.GEOMXML = []byte(strings.ReplaceAll(string(f.GEOMXML), "<sectorsize>512</sectorsize>", "<sectorsize>1024</sectorsize>"))
		},
	} {
		t.Run(label, func(t *testing.T) {
			f := fixture()
			edit(&f)
			i, e := Inspect(f)
			if e != nil {
				t.Fatal("otherwise complete inventory refused", e)
			}
			if _, e = MakePlan(i, "da1", source()); e == nil {
				t.Fatal("unsafe candidate accepted")
			}
		})
	}
}

func TestReadOnlyInventoryRejectsUnknownUsesAndIncompleteKernelInventory(t *testing.T) {
	for label, edit := range map[string]func(*Facts){
		"unknown_mount":   func(f *Facts) { f.Mounts += "pool/data /data zfs rw 0 0\n" },
		"dangling_mount":  func(f *Facts) { f.Mounts += "/dev/da99 /data ufs rw 0 0\n" },
		"dangling_swap":   func(f *Facts) { f.Swap += "/dev/da99 100 0 100 0%\n" },
		"root_missing":    func(f *Facts) { f.Mounts = "devfs /dev devfs rw 0 0\n" },
		"boot_mismatch":   func(f *Facts) { f.BootRoot = "ufs:/dev/da1" },
		"boot_type":       func(f *Facts) { f.BootRoot = "ufs:/dev/cd0" },
		"partial_disks":   func(f *Facts) { f.KernelDisks = "cd0 da0" },
		"extra_disks":     func(f *Facts) { f.KernelDisks += "da99" },
		"bad_swap_header": func(f *Facts) { f.Swap = "error reading swap" },
	} {
		t.Run(label, func(t *testing.T) {
			f := fixture()
			edit(&f)
			if _, e := Inspect(f); e == nil {
				t.Fatal("incomplete use information accepted")
			}
		})
	}
}

func TestGEOMParserRejectsAmbiguityMalformedAndUnboundedTopology(t *testing.T) {
	valid := string(fixture().GEOMXML)
	cases := map[string]string{
		"dtd":               `<!DOCTYPE mesh SYSTEM "file:///etc/passwd">` + valid,
		"namespace":         strings.Replace(valid, "<mesh>", `<mesh xmlns="urn:unexpected">`, 1),
		"unknown_element":   strings.Replace(valid, "<rank>1</rank>", "<unexpected/>", 1),
		"duplicate_name":    strings.Replace(valid, "<name>da1</name>", "<name>da1</name><name>da99</name>", 1),
		"duplicate_id":      strings.Replace(valid, `id="0x31"`, `id="0x21"`, 1),
		"dangling_ref":      strings.Replace(valid, `ref="0x31"`, `ref="0x999"`, 1),
		"wrong_owner_ref":   strings.Replace(valid, `<geom ref="0x30"/>`, `<geom ref="0x20"/>`, 1),
		"duplicate_config":  strings.Replace(valid, "<ident>DISK-B</ident>", "<ident>DISK-B</ident><ident>other</ident>", 1),
		"cycle":             strings.Replace(valid, "<rank>1</rank>", "<rank>1</rank>"+consumerXML("0x99", "0x10", "0x11", "r0w0e0"), 1),
		"trailing_document": valid + "<mesh/>",
		"misaligned":        strings.Replace(valid, "8589934592", "8589934593", 1),
		"zero_sector":       strings.Replace(valid, "<sectorsize>512</sectorsize>", "<sectorsize>0</sectorsize>", 1),
		"oversized":         strings.Repeat(" ", maxXML+1),
		"depth":             "<mesh>" + strings.Repeat("<x>", 16) + strings.Repeat("</x>", 16) + "</mesh>",
	}
	for label, data := range cases {
		t.Run(label, func(t *testing.T) {
			if _, e := graph([]byte(data)); e == nil {
				t.Fatal("unsafe XML accepted")
			}
		})
	}
}

func TestRootAliasProtectsWholeDiskAncestors(t *testing.T) {
	f := fixture()
	// Replace CD boot by a UFS provider backed by da1. Names alone must not
	// conceal the whole physical ancestor from the protected set.
	part := `<class id="0x4"><name>PART</name><geom id="0x70"><class ref="0x4"/><name>da1</name><rank>2</rank>` + consumerXML("0x71", "0x70", "0x31", "r1w0e0") + `<provider id="0x72"><geom ref="0x70"/><mode>r1w0e0</mode><name>da1p2</name><alias>ufs/artexroot</alias><mediasize>4294967296</mediasize><sectorsize>512</sectorsize><stripesize>0</stripesize><stripeoffset>0</stripeoffset></provider></geom></class>`
	f.GEOMXML = []byte(strings.Replace(string(f.GEOMXML), "</mesh>", part+"</mesh>", 1))
	f.Mounts = "/dev/ufs/artexroot / ufs rw 0 0\n"
	f.BootRoot = "ufs:/dev/da1p2"
	i, e := Inspect(f)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = MakePlan(i, "da1", source()); e == nil {
		t.Fatal("root ancestor accepted")
	}
	if _, e = MakePlan(i, "da0", source()); e != nil {
		t.Fatal("unrelated unconsumed disk refused")
	}
}

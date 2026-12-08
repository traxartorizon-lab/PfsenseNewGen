// SPDX-License-Identifier: AGPL-3.0-only
package localinput

import (
	"encoding/json"
	"strings"
	"testing"
	"unsafe"
)

func testConfig() Config {
	return Config{SchemaVersion: 1, Purpose: "synthetic_lab", PolicyPath: "/secure/policy.json", RulesPath: "/secure/rules.json", EVEPath: "/secure/eve.jsonl", CollectorID: "suricata-lab", InterfaceID: "wan"}
}

func TestConfigContract(t *testing.T) {
	cfg := testConfig()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseConfig(data)
	if err != nil || parsed != cfg {
		t.Fatalf("valid config: %v", err)
	}
	cfg.Purpose = "sensor"
	data, _ = json.Marshal(cfg)
	if _, err := parseConfig(data); err != nil {
		t.Fatalf("sensor config: %v", err)
	}
	cases := map[string]string{
		"duplicate":  `{"schemaVersion":1,"schemaVersion":1,"purpose":"sensor"}`,
		"case alias": strings.Replace(string(data), `"collectorId"`, `"CollectorId"`, 1),
		"unknown":    strings.TrimSuffix(string(data), "}") + `,"extra":true}`,
		"trailing":   string(data) + `{}`,
		"oversize":   string(data) + strings.Repeat(" ", maxConfigBytes),
		"null":       `null`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseConfig([]byte(raw)); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
	for _, field := range []string{"schemaVersion", "purpose", "policyPath", "rulesPath", "evePath", "collectorId", "interfaceId"} {
		t.Run("required "+field, func(t *testing.T) {
			var object map[string]json.RawMessage
			if err := json.Unmarshal(data, &object); err != nil {
				t.Fatal(err)
			}
			delete(object, field)
			missing, _ := json.Marshal(object)
			if _, err := parseConfig(missing); err == nil {
				t.Fatal("accepted missing field")
			}
			object[field] = json.RawMessage("null")
			null, _ := json.Marshal(object)
			if _, err := parseConfig(null); err == nil {
				t.Fatal("accepted null field")
			}
		})
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.SchemaVersion = 2 }, func(c *Config) { c.Purpose = "unattested" },
		func(c *Config) { c.CollectorID = "" }, func(c *Config) { c.InterfaceID = "wan\n" },
		func(c *Config) { c.PolicyPath = "policy.json" }, func(c *Config) { c.RulesPath = "/secure/../rules" },
		func(c *Config) { c.EVEPath = "/secure//eve" },
	} {
		invalid := testConfig()
		mutate(&invalid)
		raw, _ := json.Marshal(invalid)
		if _, err := parseConfig(raw); err == nil {
			t.Fatalf("accepted invalid config: %s", raw)
		}
	}
}

func TestCanonicalPaths(t *testing.T) {
	for _, value := range []string{"", "/", "relative", "C:/windows/file", "/a/", "/a//b", "/a/./b", "/a/../b", "/a/\x00b", "/a/\nb", "/a/\x7fb", "/a/é", "/" + strings.Repeat("a", 1024)} {
		if canonicalPath(value) {
			t.Errorf("accepted path %q", value)
		}
	}
	for _, value := range []string{DefaultConfigPath, "/a/b", "/" + strings.Repeat("a", 1023)} {
		if !canonicalPath(value) {
			t.Errorf("rejected path %q", value)
		}
	}
}

func TestACLBoundary(t *testing.T) {
	if unsafe.Sizeof(aclData{}) != 4088 || unsafe.Sizeof(aclEntry{}) != 16 || unsafe.Offsetof(aclData{}.Entries) != 24 {
		t.Fatal("unexpected ACL ABI")
	}
	makeACL := func(entries ...aclEntry) aclData {
		a := aclData{MaxCount: aclMaxEntries, Count: uint32(len(entries))}
		copy(a.Entries[:], entries)
		return a
	}
	owner := aclEntry{Tag: aclUserObj, ID: ^uint32(0), Perm: 7}
	group := aclEntry{Tag: aclGroupObj, ID: ^uint32(0), Perm: 5}
	other := aclEntry{Tag: aclOther, ID: ^uint32(0), Perm: 5}
	posix := makeACL(owner, group, other)
	if !validACL(&posix, aclAccess) {
		t.Fatal("rejected standard POSIX ACL")
	}
	nfsOwner := aclEntry{Tag: aclUserObj, ID: ^uint32(0), Perm: 0xfff9, Type: aclAllow}
	nfsEveryone := aclEntry{Tag: aclEveryone, ID: ^uint32(0), Perm: 0x1 | 0x8 | 0x40 | 0x200 | 0x1000 | 0x8000, Type: aclAllow}
	nfs := makeACL(nfsOwner, nfsEveryone)
	if !validACL(&nfs, aclNFS4) {
		t.Fatal("rejected trivial NFS4 ACL")
	}
	for _, mutation := range []uint32{0x10, 0x20, 0x80, 0x100, 0x400, 0x800, 0x2000, 0x4000} {
		for _, principal := range []aclEntry{{Tag: aclUser, ID: 1001}, {Tag: aclGroup, ID: 0}, {Tag: aclGroupObj, ID: ^uint32(0)}, {Tag: aclEveryone, ID: ^uint32(0)}} {
			principal.Perm, principal.Type = mutation, aclAllow
			a := makeACL(nfsOwner, principal)
			if validACL(&a, aclNFS4) {
				t.Fatalf("accepted external NFS4 mutation: %#v", principal)
			}
			principal.Type = aclDeny
			a = makeACL(nfsOwner, principal)
			if !validACL(&a, aclNFS4) {
				t.Fatal("rejected NFS4 deny")
			}
		}
	}
	for _, principal := range []aclEntry{{Tag: aclUser, ID: 1001}, group, other, {Tag: aclGroup, ID: 0}, {Tag: aclMask, ID: ^uint32(0)}} {
		principal.Perm = 2
		a := makeACL(owner, principal)
		if validACL(&a, aclAccess) {
			t.Fatalf("accepted external POSIX write: %#v", principal)
		}
	}
	for _, a := range []aclData{{}, {MaxCount: 255, Count: 1}, {MaxCount: 254, Count: 255}, {MaxCount: 254, Count: 1, Spare: [4]int32{1}}} {
		if validACL(&a, aclAccess) || validACL(&a, aclNFS4) {
			t.Fatal("accepted malformed ACL header")
		}
	}
	for _, entry := range []aclEntry{{Tag: 0x8000}, {Tag: aclEveryone, ID: ^uint32(0), Type: 0x400}, {Tag: aclEveryone, ID: ^uint32(0), Type: aclAllow, Flags: 0x40}, {Tag: aclEveryone, ID: ^uint32(0), Type: aclAllow, Perm: 0x10000}, {Tag: aclEveryone, ID: ^uint32(0), Type: aclAllow, Perm: 2}, {Tag: aclEveryone, ID: ^uint32(0), Type: aclAllow, Perm: 4}} {
		a := makeACL(entry)
		if validACL(&a, aclNFS4) {
			t.Fatalf("accepted unknown NFS4 entry %#v", entry)
		}
	}
}

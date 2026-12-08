// SPDX-License-Identifier: AGPL-3.0-only
package localinput

// FreeBSD's fixed-width kernel ACL ABI (24-byte header, 254 16-byte entries):
// https://raw.githubusercontent.com/freebsd/freebsd-src/releng/15.0/sys/sys/acl.h
// Reading kernel data is deliberately conservative; this is not a general ACL
// evaluator. Denies cannot make an otherwise rejected nonroot write grant safe.
const (
	aclAccess     = 2
	aclNFS4       = 4
	aclMaxEntries = 254
	aclUserObj    = 0x01
	aclUser       = 0x02
	aclGroupObj   = 0x04
	aclGroup      = 0x08
	aclMask       = 0x10
	aclOther      = 0x20
	aclEveryone   = 0x40
	aclAllow      = 0x0100
	aclDeny       = 0x0200
)

type aclEntry struct {
	Tag   uint32
	ID    uint32
	Perm  uint32
	Type  uint16
	Flags uint16
}

type aclData struct {
	MaxCount uint32
	Count    uint32
	Spare    [4]int32
	Entries  [aclMaxEntries]aclEntry
}

func validACL(acl *aclData, kind int) bool {
	if acl == nil || acl.Count == 0 || acl.Count > aclMaxEntries || acl.MaxCount > aclMaxEntries || acl.Count > acl.MaxCount || acl.Spare != [4]int32{} {
		return false
	}
	for _, entry := range acl.Entries[:acl.Count] {
		if entry.Tag != aclUser && entry.Tag != aclGroup && entry.ID != ^uint32(0) {
			return false
		}
		root := entry.Tag == aclUserObj || (entry.Tag == aclUser && entry.ID == 0)
		if kind == aclAccess {
			if entry.Tag != aclUserObj && entry.Tag != aclUser && entry.Tag != aclGroupObj && entry.Tag != aclGroup && entry.Tag != aclMask && entry.Tag != aclOther {
				return false
			}
			if entry.Type != 0 || entry.Flags != 0 || entry.Perm & ^uint32(7) != 0 || (!root && entry.Perm&2 != 0) {
				return false
			}
		} else if kind == aclNFS4 {
			if entry.Tag != aclUserObj && entry.Tag != aclUser && entry.Tag != aclGroupObj && entry.Tag != aclGroup && entry.Tag != aclEveryone {
				return false
			}
			if entry.Type != aclAllow && entry.Type != aclDeny || entry.Flags & ^uint16(0xbf) != 0 || entry.Perm & ^uint32(0xfff9) != 0 {
				return false
			}
			// data/append, named attributes, delete child, attributes, delete,
			// ACL and owner writes. Inherited-only grants are also rejected.
			const mutation = 0x10 | 0x20 | 0x80 | 0x100 | 0x400 | 0x800 | 0x2000 | 0x4000
			if entry.Type == aclAllow && !root && entry.Perm&mutation != 0 {
				return false
			}
		} else {
			return false
		}
	}
	return true
}

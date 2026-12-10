// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"strings"
	"testing"
)

func TestFactoryAccountsContainNoOldHashesOrInteractiveUsers(t *testing.T) {
	master := "root:OLD_SECRET_HASH:0:0::0:0:Personal Administrator:/root:/bin/csh\nother:HASH:2000:2000::0:0:Personal Name:/home/other:/bin/sh\nalias:HASH:0:0::0:0:Alias:/root:/bin/sh\nunbound:*:59:59::0:0:DNS service:/var/unbound:/usr/sbin/nologin\nnobody:*:65534:65534::0:0:Unprivileged:/nonexistent:/usr/sbin/nologin\n"
	groups := "wheel:*:0:root,other,alias\nunbound:*:59:\npersonal:*:2000:other\nnobody:*:65534:\n"
	password, group, err := SystemAccounts(master, groups)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"HASH", "SECRET", "Personal", "other:", "alias:"} {
		if strings.Contains(password, forbidden) || strings.Contains(group, forbidden) {
			t.Fatal("old_identity_copied")
		}
	}
	if !strings.Contains(password, "root:*:0:0::0:0:root:/root:/etc/rc.initial") || !strings.Contains(group, "wheel:*:0:root\n") {
		t.Fatal("root_console_or_group_missing")
	}
}

func TestFactoryAccountsRefuseMissingRootOrMalformedRecords(t *testing.T) {
	for _, master := range []string{"", "root:*:1:0::0:0:Root:/root:/bin/sh\n", "root:invalid\n"} {
		if _, _, err := SystemAccounts(master, "wheel:*:0:root\n"); err == nil {
			t.Fatal("unsafe_account_source_accepted")
		}
	}
}

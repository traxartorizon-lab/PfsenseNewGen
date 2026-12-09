// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import "testing"

func TestOnlyProtectedLocalLogProducerIsAccepted(t *testing.T) {
	for _, good := range []string{"0 syslogd /usr/sbin/syslogd -ss -f /var/etc/syslog.conf", "0 /usr/sbin/syslogd /usr/sbin/syslogd -s"} {
		if !SecureProducer(good) {
			t.Fatal("secure native producer rejected")
		}
	}
	for _, bad := range []string{"0 syslogd /usr/sbin/syslogd -f /var/etc/syslog.conf", "65534 syslogd /usr/sbin/syslogd -ss", "0 fake /usr/sbin/syslogd -ss", "0 syslogd /tmp/fake -ss", "0 syslogd /usr/sbin/syslogd -s -a 0.0.0.0/0"} {
		if SecureProducer(bad) {
			t.Fatal("untrusted producer accepted")
		}
	}
}

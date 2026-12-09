#!/bin/sh
# Read-only validation on the owned isolated VM. No network or install action.
set -eu
media=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
script=$media/source/install/install.sh
before=$(sha256 -q /conf/config.xml)
/bin/sh -n "$script"
[ -x /sbin/sha256 ] && [ -x /usr/bin/openssl ] && [ -x /usr/local/bin/curl ]
/bin/sh "$script" --check
/usr/local/bin/php "$media/source/pfsense/tests/bootstrap-selection.php" "$script"
[ "$(sha256 -q /conf/config.xml)" = "$before" ]
/usr/local/bin/php -l "$media/source/pfsense/artex_pf.php"
printf '{"bootstrapSyntax":true,"localPreflight":true,"configurationUnchanged":true,"networkCalls":false}\n'

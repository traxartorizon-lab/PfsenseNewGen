#!/bin/sh
set -eu
media=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
before=$(sha256 -q /conf/config.xml)
/bin/sh -n "$media/source/pfsense/artex.sh"
/usr/local/bin/php -r 'require_once("/etc/inc/service-utils.inc"); if(RCFILEPREFIX!=="/usr/local/etc/rc.d/"){exit(1);} echo "NATIVE_RC_PREFIX_VERIFIED\n";'
printf 'NATIVE_SUPERVISOR_RESULT\n'
env GOMEMLIMIT=192MiB "$media/daemontests" -test.v
[ "$(sha256 -q /conf/config.xml)" = "$before" ]
printf '{"nativeSupervisorProcesses":"passed","configurationUnchanged":true,"productionServiceActivated":false}\n'

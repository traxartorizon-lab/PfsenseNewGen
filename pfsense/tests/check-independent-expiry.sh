#!/bin/sh
set -eu
media=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
directory=/usr/local/share/pfsense-ligth-lab
/usr/local/bin/php "$media/source/pfsense/install-lab.php"
/usr/local/bin/php -l /usr/local/pkg/artex_pf.php
printf '%s' '{"operation":"install"}' | /usr/local/bin/php /usr/local/pkg/artex_pf.php
[ ! -L "$directory/artexd-expiry-check" ]
/usr/bin/install -m 0555 -o root -g wheel "$media/artexd" "$directory/artexd-expiry-check"
env GOMEMLIMIT=96MiB "$directory/pfenforce" --native-expiry-selftest
printf '{"expirySafetyChecks":"passed","productionSupervisorTested":false}\n'

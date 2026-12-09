#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
/bin/sh "$here/check-bootstrap.sh"
/bin/sh "$here/check-updater.sh"
printf '{"installerChecks":"passed","productionInstallTested":false}\n'

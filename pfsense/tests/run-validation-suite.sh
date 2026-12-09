#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
/bin/sh "$here/check-bootstrap.sh"
/bin/sh "$here/check-updater.sh"
/bin/sh "$here/run-native-pf.sh"
/bin/sh "$here/check-runtime.sh"
/bin/sh "$here/run-native-lab.sh"
printf '{"validatedSuite":"passed","bootstrap":true,"installerRecoveryTests":true,"nativePF":true,"nativeAuthentication":true}\n'

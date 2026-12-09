#!/bin/sh
set -eu
media=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
before=$(sha256 -q /conf/config.xml)
env GOMEMLIMIT=192MiB "$media/updatetests" -test.v
[ "$(sha256 -q /conf/config.xml)" = "$before" ]
printf '{"nativeInstallerTests":"passed","configurationUnchanged":true,"productionInstallTested":false}\n'

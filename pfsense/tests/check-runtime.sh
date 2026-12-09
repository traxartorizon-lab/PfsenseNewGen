#!/bin/sh
set -eu
media=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
before=$(sha256 -q /conf/config.xml)
/usr/local/bin/php -l /usr/local/pkg/artex_config.php
env GOMEMLIMIT=96MiB "$media/artexd" --check
[ "$(sha256 -q /conf/config.xml)" = "$before" ]
printf '{"nativeConfigurationCheck":true,"configurationUnchanged":true,"serviceStarted":false}\n'

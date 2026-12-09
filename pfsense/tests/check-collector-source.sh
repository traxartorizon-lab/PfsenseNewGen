#!/bin/sh
set -eu
media=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
before=$(/sbin/sha256 -q /conf/config.xml)
(cd "$media/source/artex-analysis/native/behavior"; env GOMEMLIMIT=96MiB "$media/behaviortests" -test.v)
env GOMEMLIMIT=96MiB /usr/local/share/pfsense-ligth-lab/pfenforce --collector-source-selftest
[ "$(/sbin/sha256 -q /conf/config.xml)" = "$before" ]
printf '{"collectorSourceChecks":"passed","configurationUnchanged":true,"productionServiceTested":false}\n'

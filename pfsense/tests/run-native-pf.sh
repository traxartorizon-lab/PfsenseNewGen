#!/bin/sh
# Operator-only test on the owned, isolated VM. Media integrity is checked by
# the host before attachment and by the fixed launcher before this script.
set -eu
media=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
d=/usr/local/share/pfsense-ligth-lab
[ ! -L "$d" ] && [ -d "$d" ] && [ "$(stat -f %u "$d")" = 0 ] && [ "$(stat -f %Lp "$d")" = 755 ]
for f in pfenforce policy.json eveconf.json eve.jsonl; do
    [ ! -L "$d/$f" ]
    install -m 0444 -o root -g wheel "$media/$f" "$d/$f"
done
chmod 0555 "$d/pfenforce"
printf 'NATIVE_PF_CHECK\n'
/usr/local/bin/php "$media/source/pfsense/install-lab.php"
/usr/local/bin/php -l /usr/local/pkg/artex_pf.php
printf '%s' '{"operation":"install"}' | /usr/local/bin/php /usr/local/pkg/artex_pf.php
before=$(mktemp "$d/native-pf-before.XXXXXXXX")
after=$(mktemp "$d/native-pf-after.XXXXXXXX")
chmod 0600 "$before" "$after"
/sbin/pfctl -sr > "$before"
status=0
env GOMEMLIMIT=64MiB "$d/pfenforce" --native-noc-selftest || status=$?
/sbin/pfctl -sr > "$after"
if [ "$status" -ne 0 ] && ! cmp -s "$before" "$after"; then
    printf 'NATIVE_PF_ROOT_DIFF\n'
    diff -u "$before" "$after" | head -n 24 || true
fi
if [ "$status" -eq 0 ]; then
    printf '{"nativePersistentAliases":true,"rootRuleSemanticsVerified":true,"ownedChildCleanup":true,"status":"passed"}\n'
fi
rm "$before" "$after"
exit "$status"

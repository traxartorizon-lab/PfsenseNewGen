#!/bin/sh
# Root operator test, fixed LAB installation only. Never shipped as auto-start.
set -eu
d=/usr/local/share/pfsense-ligth-lab
[ "$(id -u)" = 0 ] && [ -d "$d" ] && [ ! -L "$d" ] || exit 77
testdir=$(mktemp -d "$d/noc-auth.XXXXXXXX")
pidfile="$testdir/service.pid"
logfile="$testdir/service.log"
[ ! -e "$pidfile" ] && [ ! -L "$pidfile" ] || exit 78
[ ! -e "$logfile" ] && [ ! -L "$logfile" ] || exit 78
umask 077
stop_owned_service() {
    if [ -f "$pidfile" ] && [ ! -L "$pidfile" ]; then
        p=$(cat "$pidfile")
        case "$p" in ''|*[!0-9]*) return 1;; esac
        args=$(ps -p "$p" -o args= || true)
        if [ "$args" = "$d/pfenforce --noc-service" ]; then
            kill -TERM "$p"
            i=0
            while kill -0 "$p" 2>/dev/null; do
                i=$((i+1)); [ "$i" -le 15 ] || return 1
                sleep 1
            done
        elif [ -n "$args" ]; then
            return 1
        fi
        [ ! -e "$pidfile" ] || rm "$pidfile"
    fi
}
trap 'stop_owned_service' EXIT HUP INT TERM
/usr/sbin/daemon -p "$pidfile" -o "$logfile" /usr/bin/env GOMEMLIMIT=64MiB "$d/pfenforce" --noc-service
i=0
while [ ! -S "$d/noc.sock" ]; do
    i=$((i+1)); [ "$i" -le 10 ] || exit 79
    sleep 1
done
/usr/local/bin/php "$(dirname "$0")/native_auth_test.php"
stop_owned_service
trap - EXIT HUP INT TERM
printf '{"nativeAuthServiceStopped":true}\n'

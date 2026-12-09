#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# PROVIDE: artex
# REQUIRE: LOGIN
# KEYWORD: shutdown
# Fixed integration service. pfSense starts *.sh in its RCFILEPREFIX directory.
. /etc/rc.subr

name=artex
pidfile=/var/run/artex-daemon.pid
procname=/usr/sbin/daemon
command=/usr/sbin/daemon
command_args="-c -f -R 5 -P ${pidfile} -T artex /usr/bin/env -i PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin LC_ALL=C GOMEMLIMIT=96MiB /usr/local/sbin/artexd --supervise"
start_precmd=artex_prestart
stop_postcmd=artex_expire

artex_prestart()
{
    [ "$(/usr/bin/id -u)" = 0 ] || return 1
    /usr/local/sbin/artexd --check >/dev/null
}

artex_expire()
{
    /usr/local/sbin/artexd --expire-once >/dev/null
}

case "${1-}" in
    start|stop|restart|status|onestart|onestop|onerestart|onestatus) ;;
    *) echo 'use start, stop, restart or status' >&2; exit 64 ;;
esac
load_rc_config "$name"
run_rc_command "$1"

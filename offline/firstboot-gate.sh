#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# FreeBSD init_script runs this before the vendor rc/configuration parser.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin
export PATH
umask 077
park() {
 echo 'ARTEX_IDENTITY_GATE_STOPPED: external interfaces remain unconfigured'
 while :; do /bin/sleep 60; done
}
/usr/local/libexec/artex-firstboot --is-pending
status=$?
case "$status" in
 0)
  /sbin/mount -u -w / || park
  /usr/local/libexec/artex-firstboot --initialize
  park
  ;;
 1) exit 0 ;;
 *) park ;;
esac

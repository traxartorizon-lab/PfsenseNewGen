#!/bin/sh
# Authenticate the real locally signed laboratory package without activating it.
set -eu
media=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(/usr/bin/mktemp -d /root/.artex-release-proof.XXXXXXXX)
cleanup() {
    /bin/rm -f "$work/manifest.json" "$work/manifest.sig" "$work/payload.tar" "$work/public.pub"
    /bin/rmdir "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
before=$(/sbin/sha256 -q /conf/config.xml)
for file in manifest.json manifest.sig payload.tar; do
    /bin/cp "$media/labrelease/$file" "$work/$file"
    /bin/chmod 0600 "$work/$file"
done
/bin/cp "$media/source/install/release-public.pub" "$work/public.pub"
/usr/bin/openssl pkeyutl -verify -pubin -inkey "$work/public.pub" -rawin -in "$work/manifest.json" -sigfile "$work/manifest.sig"
env GOMEMLIMIT=96MiB "$media/artexd" --verify-release --manifest "$work/manifest.json" --signature "$work/manifest.sig" --payload "$work/payload.tar"
printf '\001' | /bin/dd of="$work/payload.tar" bs=1 count=1 conv=notrunc 2>/dev/null
if env GOMEMLIMIT=96MiB "$media/artexd" --verify-release --manifest "$work/manifest.json" --signature "$work/manifest.sig" --payload "$work/payload.tar" 2>/dev/null; then
    printf 'tampered_payload_accepted\n' >&2; exit 1
fi
/bin/cp "$media/labrelease/payload.tar" "$work/payload.tar"
printf ' ' >> "$work/manifest.json"
if env GOMEMLIMIT=96MiB "$media/artexd" --verify-release --manifest "$work/manifest.json" --signature "$work/manifest.sig" --payload "$work/payload.tar" 2>/dev/null; then
    printf 'tampered_manifest_accepted\n' >&2; exit 1
fi
[ "$(/sbin/sha256 -q /conf/config.xml)" = "$before" ]
printf '{"signedLabReleaseTrust":"passed","nativeOpenSSL":true,"nativeGoArchiveVerification":true,"tamperedInputsRefused":true,"configurationUnchanged":true,"activationRequested":false}\n'

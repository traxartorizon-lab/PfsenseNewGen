#!/bin/sh
# Bootstrap for an existing pfSense. Firmware and Netgate repositories are never
# changed. The initial copy of this script must be pinned by its published hash.
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
umask 077

fail() { printf 'ARTEX: %s\n' "$1" >&2; exit 1; }
action=check
version=latest
actions=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --check) action=check; actions=$((actions + 1)) ;;
        --install) action=install; actions=$((actions + 1)) ;;
        --update) action=update; actions=$((actions + 1)) ;;
        --version)
            shift
            [ "$#" -gt 0 ] || fail 'Falta a versão.'
            version=$1
            ;;
        *) fail 'Uso: sh install.sh [--check|--install|--update] [--version X.Y.Z]' ;;
    esac
    shift
done
[ "$actions" -le 1 ] || fail 'Escolha somente uma ação.'
[ "$(/usr/bin/id -u)" = 0 ] || fail 'Execute no terminal como root.'
[ "$(/usr/bin/uname -s)" = FreeBSD ] || fail 'Este instalador exige pfSense/FreeBSD.'
[ "$(/usr/bin/uname -m)" = amd64 ] || fail 'Arquitetura ainda não validada.'
[ -r /etc/version ] && [ -r /etc/inc/config.inc ] || fail 'Instalação pfSense não identificada.'
[ -x /usr/local/bin/php ] || fail 'PHP nativo não encontrado.'
release=$(/usr/bin/tr -d '\r\n' < /etc/version)
case "$release" in *-RELEASE) release=${release%-RELEASE} ;; esac
printf '%s\n' "$release" | /usr/bin/grep -Eq '^2\.[0-9]{1,3}\.[0-9]{1,3}$' || fail 'Edição ou formato de versão ainda não suportado.'
abi=$(/usr/bin/uname -K)
php=$(/usr/local/bin/php -r 'echo PHP_MAJOR_VERSION,".",PHP_MINOR_VERSION;')
printf '%s\n' "$abi" | /usr/bin/grep -Eq '^[1-9][0-9]{0,9}$' || fail 'ABI nativa inválida.'
printf '%s\n' "$php" | /usr/bin/grep -Eq '^[0-9]{1,2}\.[0-9]{1,2}$' || fail 'Versão PHP inválida.'
printf 'pfSense CE %s, amd64, ABI %s, PHP %s.\n' "$release" "$abi" "$php"
if [ "$action" = check ]; then
    [ "$release" = 2.9.2 ] && [ "$abi" = 1600018 ] && [ "$php" = 8.5 ] || fail 'Combinação ainda não validada localmente; instalação exige release assinada compatível. Nenhuma alteração aplicada.'
    printf 'Pré-verificação local concluída. Nenhuma configuração alterada; nenhuma conexão externa.\n'
    exit 0
fi

[ -x /usr/local/bin/curl ] && [ -x /usr/bin/openssl ] && [ -x /sbin/sha256 ] || fail 'Ferramentas nativas de verificação ausentes.'
if [ "$version" != latest ]; then
    printf '%s\n' "$version" | /usr/bin/grep -Eq '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$' || fail 'Versão inválida.'
fi

# Provisioned by the release builder. Never accept a replacement public key
# supplied by the download server or by the manifest being authenticated.
public_key='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAoQQk05/9zAuAFxZlU4WNr++kWctaMJccn4myo7J2D3o=
-----END PUBLIC KEY-----'
case "$public_key" in *__ARTEX_*) fail 'Releases assinadas ainda não foram provisionadas; instalação não habilitada.' ;; esac

work=$(/usr/bin/mktemp -d /root/artex-bootstrap.XXXXXXXX)
cleanup() {
    case "$work" in /root/artex-bootstrap.*)
        /bin/rm -f "$work/manifest.json" "$work/manifest.sig" "$work/trusted.pem" "$work/artexd" "$work/payload.tar" "$work/selection.txt"
        /bin/rmdir "$work" 2>/dev/null || true
        ;;
    esac
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
download() {
    /usr/local/bin/curl --silent --show-error --fail --location \
        --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --connect-timeout 10 --max-time 120 --max-filesize "$3" \
        --output "$2" --url "$1" || fail 'Download interrompido; nenhuma atualização aplicada.'
}
origin=https://github.com/traxartorizon-lab/PfsenseNewGen/releases
if [ "$version" = latest ]; then url=$origin/latest/download; else url=$origin/download/artex-v$version; fi
download "$url/manifest.json" "$work/manifest.json" 32768
download "$url/manifest.sig" "$work/manifest.sig" 64
[ "$(/usr/bin/stat -f %z "$work/manifest.sig")" = 64 ] || fail 'Assinatura com tamanho inválido.'
printf '%s\n' "$public_key" > "$work/trusted.pem"
/usr/bin/openssl pkeyutl -verify -pubin -inkey "$work/trusted.pem" \
    -rawin -in "$work/manifest.json" -sigfile "$work/manifest.sig" \
    >/dev/null 2>&1 || fail 'Assinatura da release inválida.'

# Only authenticated metadata reaches the native JSON parser. No values are
# evaluated as shell or PHP code; the selected fields are checked again in Go.
/usr/local/bin/php -r '
    $m=json_decode(file_get_contents($argv[1]),true,16,JSON_THROW_ON_ERROR);
    if (($m["schemaVersion"]??null)!==1 || ($m["product"]??null)!=="artex-pfsense" || ($m["productionReady"]??null)!==true ||
        !is_string($m["version"]??null) || !preg_match("/^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$/D",$m["version"]) ||
        !is_int($m["sequence"]??null) || $m["sequence"]<1 || $m["sequence"]>9007199254740991 ||
        !is_string($m["sourceCommit"]??null) || !preg_match("/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/D",$m["sourceCommit"]) ||
        !is_array($m["targets"]??null) || count($m["targets"])>16 || !is_array($m["files"]??null) || count($m["files"])>32) {exit(1);}
    $now=time(); $times=[];
    foreach(["createdAt","expiresAt"] as $field){
        if(!is_string($m[$field]??null) || !preg_match("/^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/D",$m[$field])){exit(1);}
        $date=DateTimeImmutable::createFromFormat("!Y-m-d\\TH:i:s\\Z",$m[$field],new DateTimeZone("UTC"));
        if($date===false || $date->format("Y-m-d\\TH:i:s\\Z")!==$m[$field]){exit(1);} $times[]=$date->getTimestamp();
    }
    if($now<1767225600 || $now>=4133980800 || $times[0]>$now+300 || $times[1]<=$now || $times[1]<=$times[0] || $times[1]-$times[0]>7776000){exit(1);}
    if($argv[6]!=="latest" && $argv[6]!==$m["version"]){exit(1);}
    $floor=0; $journal="/usr/local/share/artex-update/installation.json";
    if(file_exists($journal) || is_link($journal)){
        $current="";
        foreach(explode("/",ltrim($journal,"/")) as $part){
            $current.="/".$part; $s=lstat($current); $last=$current===$journal;
            if($s===false || $s["uid"]!==0 || ($s["mode"]&0022)!==0 ||
                ($s["mode"]&0170000)!==($last?0100000:0040000) ||
                ($last && (($s["mode"]&07777)!==0600 || $s["nlink"]!==1 || $s["size"]>134742016))){exit(1);}
        }
        $state=json_decode(file_get_contents($journal),true,32,JSON_THROW_ON_ERROR);
        if(($state["schemaVersion"]??null)!==1 || !is_int($state["floor"]??null) || $state["floor"]<0 ||
            $state["floor"]>9007199254740991 || ($state["pending"]??null)!==null ||
            (($argv[5]==="install")!== (($state["active"]??null)===null))){exit(1);}
        $floor=$state["floor"];
    } elseif($argv[5]!=="install"){exit(1);}
    if($m["sequence"]<=$floor){exit(1);}
    $match=false;
    foreach($m["targets"] as $t){if(is_array($t) && count($t)===5 && ($t["edition"]??null)==="CE" && ($t["version"]??null)===$argv[2] && ($t["arch"]??null)==="amd64" && ($t["kernelAbi"]??null)===(int)$argv[3] && ($t["phpMajorMinor"]??null)===$argv[4]){$match=true;}}
    $binary=null;
    foreach($m["files"] as $f){if(($f["name"]??null)==="artexd"){if($binary!==null || !is_string($f["sha256"]??null) || !preg_match("/^[a-f0-9]{64}$/D",$f["sha256"]) || !is_int($f["bytes"]??null) || $f["bytes"]<1 || $f["bytes"]>33554432){exit(1);} $binary=$f;}}
    if(!$match || $binary===null){exit(1);}
    echo $m["version"],"\n",$binary["sha256"],"\n",$binary["bytes"],"\n";
' "$work/manifest.json" "$release" "$abi" "$php" "$action" "$version" > "$work/selection.txt" || fail 'Release ainda não aprovada, incompatível ou antiga; transação pendente exige recuperação local.'
selected=$(/usr/bin/sed -n '1p' "$work/selection.txt")
expected=$(/usr/bin/sed -n '2p' "$work/selection.txt")
bytes=$(/usr/bin/sed -n '3p' "$work/selection.txt")
url=$origin/download/artex-v$selected
download "$url/artexd-freebsd-amd64" "$work/artexd" "$bytes"
[ "$(/usr/bin/stat -f %z "$work/artexd")" = "$bytes" ] && \
    [ "$(/sbin/sha256 -q "$work/artexd")" = "$expected" ] || fail 'Binário diferente da release assinada.'
/bin/chmod 0500 "$work/artexd"
download "$url/payload.tar" "$work/payload.tar" 33619968
"$work/artexd" "--$action" --manifest "$work/manifest.json" \
    --signature "$work/manifest.sig" --payload "$work/payload.tar"
/usr/local/bin/php /usr/local/pkg/artex_nginx.inc --configure-webgui
/usr/local/bin/php /usr/local/pkg/artex_ai.inc --retire-owned-configuration

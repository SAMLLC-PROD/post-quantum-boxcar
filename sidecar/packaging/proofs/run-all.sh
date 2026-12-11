#!/bin/sh
# Every S6 proof, on a fresh clean local container host (clean-host.sh), for the
# regression after each merge (SECTIONS.md, item 4). Contacts no host: the clean
# host has --network none; images go in with docker save/load.
#   sh run-all.sh REL1 IMG1 REL2 IMG2 V0_IMAGE PUBKEY_DIR OUT_DIR
# REL1/REL2: signed release dirs (build-release.sh + sign.sh); IMG1/IMG2 their images;
# V0_IMAGE: a v0.1.0 image; PUBKEY_DIR: mldsa87.pub, slhdsa.pub (public halves only);
# OUT_DIR: one log per proof. Exit 0 iff every proof's RESULT line is PASS.
# S6_PROOFS="systemd ..." runs only the named proofs (default: all five).
set -u
P=$(cd "$(dirname "$0")" && pwd)
SIDECAR=$(cd "$P/../.." && pwd)
REL1=$1 IMG1=$2 REL2=$3 IMG2=$4 V0=$5 KEYS=$6 OUT=$7
H=s6proof-host
mkdir -p "$OUT"
sh "$P/clean-host.sh" start $H || exit 1
trap 'sh "$P/clean-host.sh" stop $H' EXIT
sh "$P/clean-host.sh" load $H "$IMG1" "$IMG2" "$V0" "${APP_IMAGE:-traefik/whoami:v1.11}"
sh "$P/clean-host.sh" copy $H "$SIDECAR" /opt/s6/sidecar
sh "$P/clean-host.sh" copy $H "$REL1" /opt/s6/rel/1
sh "$P/clean-host.sh" copy $H "$REL2" /opt/s6/rel/2
docker exec $H mkdir -p /opt/s6/keys
for k in mldsa87 slhdsa; do docker exec -i $H sh -c "cat > /opt/s6/keys/$k.pub" < "$KEYS/$k.pub"; done
X="docker exec $H sh /opt/s6/sidecar/packaging/proofs"
rc=0
run() { # name cmd...
  n=$1; shift
  case " ${S6_PROOFS:-$n} " in *" $n "*) ;; *) return 0 ;; esac
  { echo "# $n on the clean host ($(docker exec $H sh -c 'systemctl --version | head -n1; docker --version; openssl version' | tr '\n' ';'))"
    echo "# \$ $*" | sed "s|$X|sh sidecar/packaging/proofs|"; "$@"; } >"$OUT/$n.log" 2>&1
  r=$(grep '^RESULT' "$OUT/$n.log" | tail -n 1)
  echo "$n: ${r:-no RESULT line}"
  case "$r" in "RESULT "*" PASS"*) ;; *) rc=1 ;; esac
}
run install-docker-run   $X/install-docker-run.sh "$IMG1"
run install-compose-pair $X/install-compose-pair.sh "$IMG1"
run systemd              $X/systemd-proof.sh /opt/s6/rel/1 "$IMG1" /opt/s6/rel/2 "$IMG2" /opt/s6/keys
run upgrade-compose      $X/upgrade-compose.sh /opt/s6/rel/1 "$IMG1" /opt/s6/rel/2 "$IMG2" /opt/s6/keys
run v0-v1                $X/v0-v1.sh "$V0" /opt/s6/rel/1 "$IMG1" /opt/s6/keys
exit $rc

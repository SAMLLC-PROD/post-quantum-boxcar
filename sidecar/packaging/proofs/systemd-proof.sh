#!/bin/sh
# Install proof (c) + upgrade/rollback under systemd (ICD I-7, I-10). Runs as root
# INSIDE the clean host (clean-host.sh), following README-install.md (c) from zero:
#   sh systemd-proof.sh REL1 IMG1 REL2 IMG2 KEYDIR
# Steps: install the unit and one instance -> PQC connection (group from the
# journal) -> exit-code behaviour (config error 2 and usage error 64: failed,
# NRestarts=0; runtime error: restarted) -> upgrade rc1 -> rc2 -> rollback to rc1 (same config) ->
# systemd-analyze security on a real systemd. Removes what it made.
set -u
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
REL1=$1 IMG1=$2 REL2=$3 IMG2=$4 KEYS=$5
[ "$(id -u)" = 0 ] || { echo "run as root inside the clean host" >&2; exit 64; }
I=edge
UNIT=$PRODUCT@$I.service
E=/etc/lattice-sidecar
U=$PKG/upgrade
VK="--mldsa-pub $KEYS/mldsa87.pub --slhdsa-pub $KEYS/slhdsa.pub"
cleanup() {
  systemctl disable --now "$UNIT" >/dev/null 2>&1; systemctl reset-failed "$UNIT" >/dev/null 2>&1
  docker rm -f s6proof-c-app s6proof-c-blocker >/dev/null 2>&1
  rm -rf "$E/pki/$I" "$E/$I.toml" "$E/$I.env" "/var/lib/$PRODUCT" "$WORKROOT/c"
}
trap cleanup EXIT
state() { # label -> image id, /about version, connection + journal group
  c=$PRODUCT-$I
  out=$(printf 'GET / HTTP/1.0\r\nHost: app\r\n\r\n' | openssl s_client -connect 127.0.0.1:9443 -servername partner.example \
        -groups SecP384r1MLKEM1024 -CAfile "$WORKROOT/c/pki/root-mldsa87.crt" -cert "$WORKROOT/c/pki/client-mldsa87.crt" \
        -key "$WORKROOT/c/pki/client-mldsa87.key" -verify_return_error -ign_eof 2>&1)
  sleep 1
  neg=$(journalctl -u "$UNIT" -o cat --no-pager 2>/dev/null | negotiated)
  echo "      [$1] unit $(systemctl is-active "$UNIT") image $(docker inspect --format '{{.Image}}' "$c" 2>/dev/null) /about version $(docker exec "$c" python /app/healthcheck.py --about-version 2>/dev/null) NRestarts=$(systemctl show -p NRestarts --value "$UNIT")"
  echo "      [$1] client (host openssl $(openssl version | cut -d' ' -f2)): $(echo "$out" | grep -E 'Negotiated TLS1.3 group|^HTTP/1' | tr '\n' ' ')"
  echo "      [$1] journal: $neg  config sha384 $(sha384sum "$E/$I.toml" | cut -c1-16)"
  echo "$out" | grep -q 'HTTP/1.[01] 200' && echo "$out" | grep -q 'Negotiated TLS1.3 group: SecP384r1MLKEM1024' \
    && echo "$neg" | grep -q '"group":"SecP384r1MLKEM1024"'
}

say "(c) systemd: $(systemctl --version | head -n 1), docker $(docker version --format '{{.Server.Version}}')"
# README (c): service account, unit
id "$PRODUCT" >/dev/null 2>&1 || useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin "$PRODUCT"
usermod -aG docker "$PRODUCT"
echo "      unit file: $(sh "$PKG/systemd/render-unit.sh" /etc/systemd/system)"
systemctl daemon-reload
# README (c): one instance. PKI from the throwaway generator, copied root-owned.
mkdir -p "$WORKROOT/c"
make_pki "$WORKROOT/c/pki" "$IMG1"
install -d -m 0755 "$E" && install -d -m 0700 "$E/pki/$I"
cp "$WORKROOT/c/pki/"* "$E/pki/$I/" && chown -R root:root "$E/pki/$I" && chmod 0600 "$E/pki/$I/"*
# the example config, with the app on this host's loopback and EVERY key path
# (cert, key, trust, allowed_peers) as ${CREDENTIALS_DIRECTORY}/pki_<file>, the
# form the unit's comment and README-install.md (c) tell the operator to write (ICD I-7).
sed -e 's#"/etc/lattice-sidecar/pki/#"${CREDENTIALS_DIRECTORY}/pki_#g' -e 's#^upstream = "app:8080"#upstream = "127.0.0.1:8080"#' \
  "$PKG/examples/inbound.toml" > "$WORKROOT/c/edge.toml"
mkdir -p "$WORKROOT/c/cred" && for f in "$E/pki/$I/"*; do cp "$f" "$WORKROOT/c/cred/pki_$(basename "$f")"; done
chown -R 10001:10001 "$WORKROOT/c/cred"
FORM=v1
if ! docker run --rm --network none -u 10001:10001 -e CREDENTIALS_DIRECTORY=/run/credentials -v "$WORKROOT/c/cred:/run/credentials:ro" \
     -v "$WORKROOT/c/edge.toml:/etc/lattice-sidecar/sidecar.toml:ro" "$IMG1" --check >/dev/null 2>&1; then
  v0ize "$WORKROOT/c/edge.toml" > "$WORKROOT/c/edge.v0.toml" && mv "$WORKROOT/c/edge.v0.toml" "$WORKROOT/c/edge.toml"; FORM=v0-rendered
fi
echo "      config: examples/inbound.toml with credential paths ($FORM):"
grep -E '^(cert|key|trust|allowed_peers) ' "$WORKROOT/c/edge.toml" | sed 's/^/        | /'
install -m 0644 "$WORKROOT/c/edge.toml" "$E/$I.toml"
echo "SIDECAR_IMAGE=$IMG1" > "$E/$I.env"
docker run -d --name s6proof-c-app --network host "$APP_IMAGE" --port 8080 >/dev/null
if systemctl enable --now "$UNIT" 2>&1 | sed 's/^/      /'; [ "$(systemctl is-active "$UNIT")" = active ]; then
  pass "(c) systemctl enable --now: active (ExecStart pre-flight --check passed, ExecStartPost saw /ready)"
else
  fail "(c) unit did not start"; journalctl -u "$UNIT" -o cat --no-pager | tail -n 20
fi
c=$PRODUCT-$I
echo "      container: ReadonlyRootfs=$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' $c) User=$(docker inspect --format '{{.Config.User}}' $c) CapDrop=$(docker inspect --format '{{.HostConfig.CapDrop}}' $c) SecurityOpt=$(docker inspect --format '{{.HostConfig.SecurityOpt}}' $c) Network=$(docker inspect --format '{{.HostConfig.NetworkMode}}' $c)"
echo "      credentials: $(docker exec $c sh -c 'ls -ln /run/credentials | tail -n +2 | awk "{print \$3\":\"\$4, \$1, \$9}"' | tr '\n' ';')"
state rc1-installed && pass "(c) PQC connection to the systemd instance; journal: group SecP384r1MLKEM1024" || fail "(c) connection"

say "exit-code behaviour (RestartPreventExitStatus=2 3 64; Restart=on-failure)"
cp "$E/$I.toml" "$WORKROOT/c/good.toml"
nostart() { # label expected-status: the unit failed with that main status and was NOT restarted
  sleep 45
  r=$(systemctl show -p ActiveState,Result,ExecMainStatus,NRestarts "$UNIT" | tr '\n' ' ')
  echo "      $1: $r"
  [ "$(systemctl show -p NRestarts --value "$UNIT")" = 0 ] && [ "$(systemctl show -p ExecMainStatus --value "$UNIT")" = "$2" ] \
    && [ "$(systemctl show -p ActiveState --value "$UNIT")" = failed ]
}
printf '\nnot_a_key = 1\n' >> "$E/$I.toml"
T0=$(date '+%Y-%m-%d %H:%M:%S'); sleep 1
systemctl restart "$UNIT" >/dev/null 2>&1
n2=$(nostart "config error (unknown key)" 2; echo "rc=$?")
echo "$n2" | sed '$d'
echo "      config_error lines in the journal since the restart: $(journalctl -u "$UNIT" -o cat --no-pager --since "$T0" | grep -c '"event":"config_error"'); last lines:"
journalctl -u "$UNIT" -o cat --no-pager --since "$T0" | tail -n 6 | sed 's/^/        | /'
case "$n2" in *rc=0) pass "config error: pre-flight --check exit 2 is the main status; unit failed, NRestarts=0 (ICR-3-S6)" ;;
  *) fail "config error (exit 2 from the --check pre-flight) was restarted or not failed (ICD I-7)" ;; esac
cp "$WORKROOT/c/good.toml" "$E/$I.toml"; systemctl stop "$UNIT" >/dev/null 2>&1; systemctl reset-failed "$UNIT"
# usage error: shell syntax in SIDECAR_RUN_ARGS -> exit 64 before anything runs, not restarted
cp "$E/$I.env" "$WORKROOT/c/good.env"
echo 'SIDECAR_RUN_ARGS=--label x=$(touch /tmp/s6proof-pwned)' >> "$E/$I.env"
systemctl start "$UNIT" >/dev/null 2>&1
n3=$(nostart "usage error (shell syntax in SIDECAR_RUN_ARGS)" 64; echo "rc=$?")
echo "$n3" | sed '$d'
case "$n3" in *rc=0) [ ! -e /tmp/s6proof-pwned ] && pass "SIDECAR_RUN_ARGS with shell syntax: exit 64, nothing run, NRestarts=0" \
                       || fail "SIDECAR_RUN_ARGS was executed" ;;
  *) fail "SIDECAR_RUN_ARGS with shell syntax was not a usage error (64, no restart)" ;; esac
cp "$WORKROOT/c/good.env" "$E/$I.env"; systemctl reset-failed "$UNIT" >/dev/null 2>&1
cp "$WORKROOT/c/good.toml" "$E/$I.toml"; systemctl stop "$UNIT" >/dev/null 2>&1; systemctl reset-failed "$UNIT"
# runtime error: the admin port is taken -> the sidecar exits 1 after --check passed -> restarted
docker run -d --name s6proof-c-blocker --network host "$APP_IMAGE" --port 9901 >/dev/null; sleep 1
systemctl start "$UNIT" >/dev/null 2>&1; sleep 14
n=$(systemctl show -p NRestarts --value "$UNIT")
ms=$(journalctl -u "$UNIT" -o cat --no-pager | grep -c '"event":"fatal"')
echo "      runtime error (admin port in use): NRestarts=$n, fatal events in the journal: $ms"
docker rm -f s6proof-c-blocker >/dev/null
[ "$n" -ge 1 ] && pass "runtime error (exit 1) is restarted (NRestarts=$n)" || fail "runtime error not restarted"
systemctl reset-failed "$UNIT" >/dev/null 2>&1; systemctl restart "$UNIT"
state recovered >/dev/null && pass "back up after the blocker is removed" || fail "did not recover"

say "upgrade rc1 -> rc2 under systemd (same config)"
C0=$(sha384sum "$E/$I.toml")
sh "$U/upgrade.sh" --mode systemd --instance $I --release "$REL2" --image "$IMG2" $VK 2>&1 | grep -vE '^ +OK ' | sed 's/^/      /'
state after-upgrade && [ "$(sha384sum "$E/$I.toml")" = "$C0" ] && docker exec "$c" python /app/healthcheck.py --about-version | grep -qx 1.0.0-rc2 \
  && pass "systemd upgraded to rc2: serving, /about 1.0.0-rc2, config unchanged" || fail "systemd upgrade"
say "rollback rc2 -> rc1 under systemd"
sh "$U/rollback.sh" --mode systemd --instance $I 2>&1 | sed 's/^/      /'
state after-rollback && [ "$(sha384sum "$E/$I.toml")" = "$C0" ] && docker exec "$c" python /app/healthcheck.py --about-version | grep -qx 1.0.0-rc1 \
  && pass "systemd rolled back to rc1: serving, /about 1.0.0-rc1, config unchanged" || fail "systemd rollback"

say "systemd-analyze security $UNIT ($(systemctl --version | head -n 1))"
systemd-analyze security --no-pager "$UNIT" 2>&1 | tail -n 1 | sed 's/^/      /'
systemd-analyze security --no-pager "$UNIT" > "$WORKROOT/security.txt" 2>&1
grep -E '^✗' "$WORKROOT/security.txt" | sed 's/^/      /' | head -n 20
[ "${FAILED:-0}" -eq 0 ] && { echo "RESULT systemd PASS"; exit 0; } || { echo "RESULT systemd FAIL ($FAILED)"; exit 1; }

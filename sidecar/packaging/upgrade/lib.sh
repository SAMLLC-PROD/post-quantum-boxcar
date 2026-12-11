# Shared by upgrade.sh and rollback.sh (ICD I-10). Sourced, not run.
# POSIX sh. Needs docker (and, for --mode systemd, systemctl + systemd-run, as root).

HERE=$(cd "$(dirname "$0")" && pwd)
PKG=$(cd "$HERE/.." && pwd)
NAMES=$PKG/../product-name.sh
PRODUCT=$(sh "$NAMES" name)
RUNTIME=${SIDECAR_RUNTIME:-docker}

log()  { echo "$(date -u +%H:%M:%SZ) $*"; }
die()  { echo "$(date -u +%H:%M:%SZ) ERROR $*" >&2; exit 1; }
usage_die() { echo "$USAGE" >&2; exit 64; }

# --- options common to both scripts
MODE= COMPOSE_FILE= ENV_FILE= SERVICES= INSTANCE= ETC= STATE= TIMEOUT=90
RELEASE= IMAGE= SNAPSHOT= VERIFY_ARGS= TRUSTED_VERIFY_IMAGE=
parse_common() { # sets SHIFT_BY
  SHIFT_BY=2
  case "$1" in
    --compose-file) COMPOSE_FILE=$2 ;;
    --env-file) ENV_FILE=$2 ;;
    --service) SERVICES="$SERVICES $2" ;;
    --instance) INSTANCE=$2 ;;
    --etc) ETC=$2 ;;
    --state) STATE=$2 ;;
    --timeout) TIMEOUT=$2 ;;
    --release) RELEASE=$2 ;;
    --image) IMAGE=$2 ;;
    --snapshot) SNAPSHOT=$2 ;;
    --verify-with-image) TRUSTED_VERIFY_IMAGE=$2 ;;
    --mldsa-pub|--slhdsa-pub|--expect-mldsa-fpr|--expect-slhdsa-fpr) VERIFY_ARGS="$VERIFY_ARGS $1 $2" ;;
    *) return 1 ;;
  esac
}

setup_mode() {
  case "$MODE" in
    compose)
      [ -n "$COMPOSE_FILE" ] && [ -f "$COMPOSE_FILE" ] || usage_die
      COMPOSE_FILE=$(cd "$(dirname "$COMPOSE_FILE")" && pwd)/$(basename "$COMPOSE_FILE")
      PROJECT_DIR=$(dirname "$COMPOSE_FILE")
      ENV_FILE=${ENV_FILE:-$PROJECT_DIR/.env}
      ETC=${ETC:-$PROJECT_DIR}
      STATE=${STATE:-$PROJECT_DIR/.sidecar-state}
      # Default: every service in the file except the stand-in `app`.
      [ -n "$SERVICES" ] || SERVICES=$(cd "$PROJECT_DIR" && $RUNTIME compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" \
                                      config --services 2>/dev/null | grep -vx app | tr '\n' ' ')
      [ -n "$SERVICES" ] || die "no services found in $COMPOSE_FILE"
      ;;
    systemd)
      [ -n "$INSTANCE" ] || usage_die
      ETC=${ETC:-/etc/lattice-sidecar}
      ENV_FILE=${ENV_FILE:-$ETC/$INSTANCE.env}
      STATE=${STATE:-/var/lib/$PRODUCT/$INSTANCE}
      UNIT=$PRODUCT@$INSTANCE.service
      ;;
    *) usage_die ;;
  esac
  [ -f "$ENV_FILE" ] || die "env file $ENV_FILE not found (it holds SIDECAR_IMAGE=)"
  mkdir -p "$STATE/snapshots" && chmod 0700 "$STATE" "$STATE/snapshots"
}

current_image() { sed -n 's/^SIDECAR_IMAGE=//p' "$ENV_FILE" | tail -n 1; }
set_image() { # ref: rewrite the SIDECAR_IMAGE line, atomically
  tmp=$ENV_FILE.tmp.$$
  if grep -q '^SIDECAR_IMAGE=' "$ENV_FILE"; then
    sed "s|^SIDECAR_IMAGE=.*|SIDECAR_IMAGE=$1|" "$ENV_FILE" >"$tmp"
  else
    { cat "$ENV_FILE"; echo "SIDECAR_IMAGE=$1"; } >"$tmp"
  fi
  chmod --reference="$ENV_FILE" "$tmp" 2>/dev/null || true
  mv "$tmp" "$ENV_FILE"
}
image_id() { $RUNTIME image inspect "$1" --format '{{.Id}}' 2>/dev/null; }
ensure_image() { # pull by digest if it is not here yet
  image_id "$1" >/dev/null || { log "pull $1"; $RUNTIME pull "$1" >/dev/null || die "cannot pull $1"; }
}

# --- verify a release dir (verify.sh), and that IMAGE is the manifest's image
openssl_ok() { openssl list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-87'; }
verify_release() { # release-dir image verify-image
  [ -f "$1/RELEASE-MANIFEST.json" ] || die "no RELEASE-MANIFEST.json in $1"
  if openssl_ok && [ -z "$TRUSTED_VERIFY_IMAGE" ]; then
    log "verify $1 (host openssl)"
    # shellcheck disable=SC2086
    out=$(sh "$PKG/release/verify.sh" "$1" $VERIFY_ARGS --image "$2" 2>&1)
    rc=$?
    echo "$out" | sed 's/^/    /'
  else
    vi=${TRUSTED_VERIFY_IMAGE:-$3}
    log "verify $1 (host openssl has no ML-DSA: inside the already-trusted image $vi)"
    mounts= args=
    set -- "$1" "$2" "$3" $VERIFY_ARGS
    rel=$1 img=$2; shift 3
    while [ $# -gt 0 ]; do
      case "$1" in
        --mldsa-pub|--slhdsa-pub) mounts="$mounts -v $(cd "$(dirname "$2")" && pwd)/$(basename "$2"):/keys/${1#--}:ro"; args="$args $1 /keys/${1#--}" ;;
        *) args="$args $1 $2" ;;
      esac
      shift 2
    done
    # shellcheck disable=SC2086
    out=$($RUNTIME run --rm --network none --read-only -v "$(cd "$rel" && pwd):/r:ro" $mounts \
          --entrypoint release-verify "$vi" /r $args 2>&1)
    rc=$?
    echo "$out" | sed 's/^/    /'
    if [ $rc -eq 0 ]; then
      arch=$(uname -m); case "$arch" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; esac
      want=$(awk -v a="\"$arch\": {" 'index($0, a){f=1} f && /"image_id":/{print; exit}' "$rel/RELEASE-MANIFEST.json" \
             | sed -n 's/.*"image_id": "\(sha256:[0-9a-f]\{64\}\)".*/\1/p')
      have=$(image_id "$img")
      if [ -n "$want" ] && [ "$have" = "$want" ]; then echo "    OK    image $arch: local id $have is the manifest's"
      else echo "    FAIL  image $arch: local id '${have:-none}' is not the manifest's '${want:-none}'"; rc=1; fi
    fi
  fi
  [ $rc -eq 0 ] || die "release verification FAILED: nothing changed"
}

# --- snapshot / restore the config directory and the image line
snapshot() { # -> prints the snapshot dir
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  d=$STATE/snapshots/$ts
  mkdir -p "$d" && chmod 0700 "$d"
  # The state dir is excluded when it sits inside ETC (compose default).
  ( umask 077; tar -C "$ETC" --exclude=./.sidecar-state -cf "$d/etc.tar" . ) || die "snapshot of $ETC failed"
  cp -p "$ENV_FILE" "$d/image.env"
  current_image >"$d/previous-image"
  echo "$d" >"$STATE/last-snapshot"
  # keep the newest 5 snapshots
  ls -1d "$STATE"/snapshots/*/ 2>/dev/null | sort | head -n -5 | while read -r old; do rm -rf "$old"; done
  echo "$d"
}
restore_snapshot() { # dir
  [ -f "$1/etc.tar" ] || die "snapshot $1 has no etc.tar"
  aside=$STATE/before-rollback-$(date -u +%Y%m%dT%H%M%SZ)
  mkdir -p "$aside" && chmod 0700 "$aside"
  ( umask 077; tar -C "$ETC" --exclude=./.sidecar-state -cf "$aside/etc.tar" . )
  tar -C "$ETC" -xpf "$1/etc.tar"
  cp -p "$1/image.env" "$ENV_FILE"
}

# --- pre-flight: --check the CURRENT config with a given image, as the service would run it
preflight() { # image
  case "$MODE" in
    compose)
      for s in $SERVICES; do
        out=$(cd "$PROJECT_DIR" && SIDECAR_IMAGE=$1 $RUNTIME compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" \
              run --rm --no-deps -T "$s" --check 2>&1)
        rc=$?
        echo "$out" | tail -n 3 | sed "s/^/    [$s] /"
        [ $rc -eq 0 ] || { log "pre-flight --check FAILED for $s with $1 (exit $rc)"; return $rc; }
      done ;;
    systemd)
      out=$(systemd-run --quiet --wait --collect --pipe --uid="$PRODUCT" --gid="$PRODUCT" \
              -p SupplementaryGroups=docker -p "LoadCredential=pki:$ETC/pki/$INSTANCE" \
              /bin/sh -c "$RUNTIME run --rm --pull=never --network none --read-only --user 10001:10001 \
                --cap-drop ALL --security-opt no-new-privileges \
                -v $ETC/$INSTANCE.toml:/etc/lattice-sidecar/sidecar.toml:ro \
                -v \"\$CREDENTIALS_DIRECTORY\":/run/credentials:ro -e CREDENTIALS_DIRECTORY=/run/credentials \
                $1 --check" 2>&1)
      rc=$?
      echo "$out" | tail -n 3 | sed 's/^/    /'
      [ $rc -eq 0 ] || { log "pre-flight --check FAILED with $1 (exit $rc)"; return $rc; } ;;
  esac
}

# --- swap to the image in the env file, and wait for /ready
containers() {
  case "$MODE" in
    compose) for s in $SERVICES; do (cd "$PROJECT_DIR" && $RUNTIME compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" ps -q "$s"); done ;;
    systemd) echo "$PRODUCT-$INSTANCE" ;;
  esac
}
swap() {
  case "$MODE" in
    compose) (cd "$PROJECT_DIR" && $RUNTIME compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" up -d --no-deps $SERVICES) 2>&1 | sed 's/^/    /' ;;
    systemd) systemctl restart "$UNIT" ;;   # ExecStartPost waits for /ready
  esac
}
wait_ready() { # -> 0 when every sidecar container is healthy (admin off: running)
  i=0
  while [ $i -lt "$TIMEOUT" ]; do
    all=1
    for c in $(containers); do
      st=$($RUNTIME inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$c" 2>/dev/null)
      case "$st" in healthy) ;; running) $RUNTIME exec "$c" python /app/healthcheck.py || all=0 ;; *) all=0 ;; esac
    done
    [ -n "$(containers)" ] && [ $all = 1 ] && return 0
    i=$((i + 1)); sleep 1
  done
  return 1
}
report_running() { # one line per sidecar container: image id + /about version
  for c in $(containers); do
    log "running: $($RUNTIME inspect --format '{{.Name}}' "$c" | tr -d /) image $($RUNTIME inspect --format '{{.Image}}' "$c") /about version $($RUNTIME exec "$c" python /app/healthcheck.py --about-version)"
  done
}

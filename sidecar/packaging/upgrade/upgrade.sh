#!/bin/sh
# Upgrade a running sidecar to a verified release (ICD I-10):
#   verify -> snapshot -> pre-flight --check -> swap -> wait for /ready
# and roll back automatically if the new image does not become ready.
#
#   sh upgrade.sh --mode compose --compose-file FILE [--service S ...] [--env-file F]
#                 --release DIR --image REF [verify options] [--etc DIR] [--state DIR] [--timeout S]
#   sh upgrade.sh --mode systemd --instance NAME   (as root)
#                 --release DIR --image REF [verify options] [--etc DIR] [--state DIR] [--timeout S]
#
# --release DIR  the release directory (RELEASE-MANIFEST.json, both .sig, SHA384SUMS, ...)
# --image REF    the image to run, by digest (<REGISTRY>/<IMAGE_NAME>@sha256:...), or a local
#                ref; it is pulled if absent, and its id must equal the manifest's.
# verify options passed to verify.sh: --mldsa-pub F --slhdsa-pub F --expect-mldsa-fpr H
#                --expect-slhdsa-fpr H. If this host's openssl has no ML-DSA (OpenSSL < 3.5),
#                verify.sh runs inside the image that is running NOW (it was verified when it
#                was installed), or inside --verify-with-image REF.
# compose: the config dir defaults to the compose file's directory, the image
#   line is SIDECAR_IMAGE= in its .env, state goes to DIR/.sidecar-state/.
# systemd: the config dir is /etc/lattice-sidecar/, the image line is
#   SIDECAR_IMAGE= in /etc/lattice-sidecar/NAME.env, state goes to /var/lib/<product>/NAME/.
# The snapshot holds the whole config dir (including key files, mode 0700) and the
# previous image line; rollback.sh restores it.
#
# Exit 0 upgraded and ready. 1 refused or failed (the line before says which step;
# nothing changed if it failed before the swap; after the swap it rolled back). 64 usage.
set -u
USAGE="usage: upgrade.sh --mode compose|systemd (--compose-file F [--service S] | --instance NAME) --release DIR --image REF [options]"
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE=${2:-}; shift 2 || usage_die ;;
    -h|--help) usage_die ;;
    *) [ $# -ge 2 ] && parse_common "$1" "$2" || usage_die; shift $SHIFT_BY ;;
  esac
done
[ -n "$RELEASE" ] && [ -n "$IMAGE" ] || usage_die
setup_mode
OLD=$(current_image)
[ -n "$OLD" ] || die "no SIDECAR_IMAGE= line in $ENV_FILE: install first (README-install.md)"
log "upgrade $MODE: $OLD -> $IMAGE"
report_running

log "step 1/5 verify the release"
ensure_image "$IMAGE"
verify_release "$RELEASE" "$IMAGE" "$OLD"

log "step 2/5 snapshot $ETC"
SNAP=$(snapshot) || exit 1
log "    snapshot $SNAP (previous image $OLD)"

log "step 3/5 pre-flight --check of the existing config with the new image"
preflight "$IMAGE" || die "pre-flight failed: nothing changed (still on $OLD)"

log "step 4/5 swap"
set_image "$IMAGE"
swap

log "step 5/5 wait for /ready (up to ${TIMEOUT}s)"
if wait_ready; then
  report_running
  log "UPGRADED to $IMAGE (rollback: rollback.sh with the same --mode options; snapshot $SNAP)"
  exit 0
fi
log "not ready after ${TIMEOUT}s: rolling back to $OLD"
restore_snapshot "$SNAP"
swap
wait_ready && { report_running; die "upgrade FAILED and was ROLLED BACK to $OLD"; }
die "upgrade FAILED and the rollback did not become ready either: look at the logs"

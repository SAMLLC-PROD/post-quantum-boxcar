#!/bin/sh
# Roll back to the state before the last upgrade (ICD I-10): restore the config
# snapshot and the previous image line, pre-flight --check that pair, swap, and
# wait for /ready.
#
#   sh rollback.sh --mode compose --compose-file FILE [--service S ...] [--snapshot DIR] [--release DIR verify options]
#   sh rollback.sh --mode systemd --instance NAME [--snapshot DIR] [--release DIR verify options]   (as root)
#
# --snapshot DIR  default: the last one upgrade.sh took (STATE/last-snapshot).
# --release DIR   optional: re-verify the release being rolled back TO before using it.
# The current config dir is set aside under STATE/before-rollback-<time>/ first,
# so a rollback can itself be undone.
# A config written for a newer release may not load on the older one (a v1 file
# on v0 exits 2: ICD I-1). That is why the snapshot is restored WITH the image:
# the pre-flight below runs the old image against the restored config.
# Exit 0 rolled back and ready. 1 failed. 64 usage.
set -u
USAGE="usage: rollback.sh --mode compose|systemd (--compose-file F [--service S] | --instance NAME) [--snapshot DIR] [--release DIR]"
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE=${2:-}; shift 2 || usage_die ;;
    -h|--help) usage_die ;;
    *) [ $# -ge 2 ] && parse_common "$1" "$2" || usage_die; shift $SHIFT_BY ;;
  esac
done
setup_mode
SNAPSHOT=${SNAPSHOT:-$(cat "$STATE/last-snapshot" 2>/dev/null)}
[ -n "$SNAPSHOT" ] && [ -f "$SNAPSHOT/etc.tar" ] || die "no snapshot to roll back to (STATE $STATE)"
CUR=$(current_image)
PREV=$(cat "$SNAPSHOT/previous-image")
[ -n "$PREV" ] || die "snapshot $SNAPSHOT has no previous image"
log "rollback $MODE: $CUR -> $PREV (snapshot $SNAPSHOT)"
report_running
ensure_image "$PREV"
if [ -n "$RELEASE" ]; then
  log "step 0 re-verify the release being rolled back to"
  verify_release "$RELEASE" "$PREV" "$PREV"
fi

log "step 1/4 restore the config snapshot and the previous image line"
restore_snapshot "$SNAPSHOT"
log "step 2/4 pre-flight --check of the restored config with $PREV"
if ! preflight "$PREV"; then
  log "pre-flight failed: putting back what was there"
  tar -C "$ETC" -xpf "$(ls -1d "$STATE"/before-rollback-*/ | sort | tail -n 1)etc.tar"
  set_image "$CUR"
  die "rollback refused: the restored config does not load on $PREV (nothing swapped)"
fi
log "step 3/4 swap"
swap
log "step 4/4 wait for /ready (up to ${TIMEOUT}s)"
wait_ready || die "rollback swapped but the sidecar is not ready: look at the logs"
report_running
log "ROLLED BACK to $PREV"

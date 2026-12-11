#!/bin/sh
# Headless browser peer, run INSIDE sidecar-test:s2-browsers (Playwright image +
# NSS certutil) sharing the lab's network namespace (--network container:<lab>).
# Each run makes a THROWAWAY profile whose NSS database trusts the fixture CA.
# NSS (certutil) cannot import an ML-DSA certificate (SEC_ERROR_ADDING_CERT), so
# only the classical fixture root (root-p384) can be trusted that way.
# chromium-mldsa adds Chromium's per-profile SPKI allow-list for the two ML-DSA
# fixture leaves (/w/pki/mldsa-leaf-spki-sha256.txt), the only way to make this
# Chromium accept an ML-DSA chain from a private CA. Output on stdout.
#   browser.sh chromium PORT ID        dump-dom of https://localhost:PORT/ + a NetLog
#   browser.sh chromium-mldsa PORT ID  the same, ML-DSA fixture leaves allow-listed
#   browser.sh firefox PORT ID         headless screenshot of https://localhost:PORT/
#   browser.sh versions
set -u
CHROME=$(ls -d /ms-playwright/chromium-*/chrome-linux*/chrome | head -1)
FIREFOX=$(ls -d /ms-playwright/firefox-*/firefox/firefox | head -1)
trust() { # $1 = NSS db dir
  mkdir -p "$1" && certutil -N -d "sql:$1" --empty-password
  certutil -A -d "sql:$1" -n s2-fixture-root-p384 -t "C,," -i /w/pki/root-p384.crt
}
case "$1" in
  versions) "$CHROME" --version; "$FIREFOX" --version 2>/dev/null | tail -1 ;;
  chromium|chromium-mldsa)
    port=$2 id=$3 home=$(mktemp -d) extra=
    trust "$home/.pki/nssdb"
    [ "$1" = chromium-mldsa ] && extra="--ignore-certificate-errors-spki-list=$(paste -sd, /w/pki/mldsa-leaf-spki-sha256.txt)"
    mkdir -p /w/browser
    HOME=$home timeout 40 "$CHROME" --headless=new --no-sandbox --disable-gpu --no-first-run \
      --disable-background-networking --disable-component-update --disable-sync --disable-default-apps \
      --no-default-browser-check --disable-domain-reliability $extra \
      --user-data-dir="$home/profile" --log-net-log="/w/browser/$id.netlog" --net-log-capture-mode=Default \
      --dump-dom "https://localhost:$port/" 2>"$home/stderr"
    echo "[chromium exit $?]"
    echo "NETLOG browser/$id.netlog"
    rm -rf "$home" ;;
  firefox)
    port=$2 id=$3 prof=$(mktemp -d)
    trust "$prof"
    printf 'user_pref("browser.shell.checkDefaultBrowser", false);\nuser_pref("datareporting.policy.dataSubmissionEnabled", false);\nuser_pref("toolkit.telemetry.enabled", false);\n' > "$prof/user.js"
    HOME=$prof MOZ_HEADLESS=1 timeout 60 "$FIREFOX" --headless --no-remote --profile "$prof" \
      --screenshot "$prof/shot.png" "https://localhost:$port/" >"$prof/out" 2>&1
    echo "[firefox exit $?]"
    rm -rf "$prof" ;;
  *) echo "usage: browser.sh versions|chromium|chromium-mldsa|firefox PORT ID" >&2; exit 64 ;;
esac

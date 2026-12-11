#!/bin/sh
# Open Quantum Safe peer, run INSIDE an openquantumsafe/curl or openquantumsafe/nginx
# container that shares the lab's network namespace (--network container:<lab>),
# so it reaches the sidecar on loopback and nothing else. /w = the run directory.
#   oqs.sh pki                 make an ML-DSA-87 root + leaf with the OQS OpenSSL (/w/oqs-pki)
#   oqs.sh has-group G         exit 0 if this OQS build can offer TLS group G
#   oqs.sh kems                list the OQS provider's KEMs (for the SKIP lines)
#   oqs.sh curl PORT G|default curl to the sidecar; -v output on stdout
#   oqs.sh nginx PORT G        run nginx (foreground) on 127.0.0.1:PORT, group G only
set -eu
cmd=$1; shift
case "$cmd" in
  pki)
    mkdir -p /w/oqs-pki && cd /w/oqs-pki
    openssl req -x509 -new -newkey mldsa87 -keyout ca.key -out root.crt -nodes -days 30 \
      -subj "/O=S2 OQS TEST/CN=OQS root (mldsa87)" \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
    openssl req -new -newkey mldsa87 -keyout leaf.key -out leaf.csr -nodes -subj "/O=S2 OQS TEST/CN=localhost" 2>/dev/null
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > leaf.ext
    openssl x509 -req -in leaf.csr -CA root.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 30 -extfile leaf.ext 2>/dev/null
    rm -f leaf.csr leaf.ext && chmod 600 ca.key leaf.key && chmod 644 root.crt leaf.crt
    openssl x509 -in leaf.crt -noout -subject ;;
  has-group)
    # s_client refuses an unknown group name before it opens a socket
    out=$(openssl s_client -groups "$1" -connect 127.0.0.1:9 </dev/null 2>&1 || true)
    echo "$out" | grep -qiE 'groups|curves' && exit 1 || exit 0 ;;
  kems)
    openssl list -kem-algorithms -provider oqsprovider 2>/dev/null | sed -n 's/^ *\([A-Za-z0-9_]*\) @ oqsprovider$/\1/p' | sort -u | tr '\n' ' ' ;;
  curl)
    port=$1 g=$2
    set -- -sS -v --cacert /w/pki/all-roots.pem --tlsv1.3 --max-time 10
    [ "$g" = default ] || set -- "$@" --curves "$g"
    curl "$@" "https://localhost:$port/" 2>&1 || echo "[curl exit $?]" ;;
  nginx)
    port=$1 g=$2 conf=/tmp/nginx-s2.conf
    cat > $conf <<NGX
worker_processes 1;
daemon off;
pid /tmp/nginx-s2.pid;
error_log stderr info;
events { worker_connections 64; }
http {
  access_log off;
  client_body_temp_path /tmp/cb; proxy_temp_path /tmp/px; fastcgi_temp_path /tmp/fc; uwsgi_temp_path /tmp/uw; scgi_temp_path /tmp/sc;
  server {
    listen 127.0.0.1:$port ssl;
    ssl_certificate /w/oqs-pki/leaf.crt;
    ssl_certificate_key /w/oqs-pki/leaf.key;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve $g;
    location / { return 200 "oqs-peer curve=\$ssl_curve proto=\$ssl_protocol cipher=\$ssl_cipher\n"; }
  }
}
NGX
    exec nginx -e stderr -c $conf ;;
  *) echo "usage: oqs.sh pki|has-group G|kems|curl PORT G|nginx PORT G" >&2; exit 64 ;;
esac

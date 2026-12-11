#!/bin/sh
# A clean, throwaway, LOCAL container host for the install / upgrade proofs:
# systemd as PID 1 and its own dockerd (s6-systemd-host:local, systemd-host/Dockerfile).
# It has no network (--network none): images are loaded into it with docker save/load.
#   sh clean-host.sh start NAME                      start it, wait for systemd + dockerd
#   sh clean-host.sh load NAME IMAGE...              copy images in (docker save | docker load)
#   sh clean-host.sh copy NAME SRC DEST              copy a host dir in (tar)
#   sh clean-host.sh exec NAME CMD...                run a command in it
#   sh clean-host.sh stop NAME                       remove it and its docker volume
# Why: the proofs need `no-new-privileges` (this repo's run flags), systemd, and
# a docker daemon that can bind-mount /run/credentials. A snap-confined docker on
# the build host refuses every exec under no-new-privileges, so the proofs run here.
set -eu
HOSTIMG=${S6_HOST_IMAGE:-s6-systemd-host:local}
cmd=${1:?usage: clean-host.sh start|load|copy|exec|stop NAME ...}; N=${2:?NAME}; shift 2
case "$cmd" in
  start)
    docker rm -f -v "$N" >/dev/null 2>&1 || true
    docker run -d --name "$N" --hostname "$N" --privileged --cgroupns=private --network none \
      --tmpfs /run --tmpfs /run/lock --mount type=volume,dst=/var/lib/docker "$HOSTIMG" >/dev/null
    i=0
    until docker exec "$N" sh -c 'systemctl is-system-running --wait >/dev/null 2>&1; docker info >/dev/null 2>&1'; do
      i=$((i + 1)); [ $i -lt 60 ] || { echo "clean host $N: dockerd did not come up" >&2; docker exec "$N" systemctl status docker --no-pager | tail -n 20 >&2; exit 1; }
      sleep 2
    done
    # docker mounts the container's /run (tmpfs) with PRIVATE propagation. systemd
    # mounts each unit's LoadCredential= directory in a child namespace and relies on
    # propagation to make it visible outside (a real host's / is shared from boot).
    # Without this, dockerd bind-mounts an empty /run/credentials/<unit>.
    docker exec "$N" mount --make-rshared /
    echo "clean host $N up: $(docker exec "$N" sh -c 'systemctl --version | head -n1; docker --version; openssl version')" ;;
  load) for i in "$@"; do docker save "$i" | docker exec -i "$N" docker load -q; done ;;
  copy) docker exec "$N" mkdir -p "$2"; tar -C "$1" -cf - . | docker exec -i "$N" tar -C "$2" -xf - ;;
  exec) exec docker exec -i "$N" "$@" ;;
  stop) docker rm -f -v "$N" >/dev/null 2>&1 || true ;;
  *) echo "unknown command $cmd" >&2; exit 64 ;;
esac

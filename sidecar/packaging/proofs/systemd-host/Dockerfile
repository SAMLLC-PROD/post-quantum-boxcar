# A throwaway LOCAL systemd host for the install / upgrade proofs (systemd tests run in a local VM or a privileged local
# container, never on a real host). systemd as PID 1 + its own dockerd (docker-in-docker), so
# LoadCredential= directories are real host paths for the daemon that mounts them.
#   docker build -t s6-systemd-host:local sidecar/packaging/proofs/systemd-host
#   (run it with proofs/systemd-proof.sh; it needs --privileged and --cgroupns=host)
FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ENV DEBIAN_FRONTEND=noninteractive container=docker
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus docker.io docker-cli docker-compose openssl \
      ca-certificates curl iproute2 procps \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && systemctl mask getty@tty1.service systemd-logind.service console-getty.service \
    && systemctl enable docker.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

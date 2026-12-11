# Test host for scripts/install-linux.sh and packaging/linux/finksafe.service: Ubuntu 24.04 with systemd as PID 1
# (systemd 255: systemd-creds, LoadCredentialEncrypted=). Used by scripts/linux-install-test.sh.
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus libcurl4 ca-certificates acl python3 sudo \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask systemd-logind.service getty.target console-getty.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

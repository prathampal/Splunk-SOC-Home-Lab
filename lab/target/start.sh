#!/usr/bin/env bash
set -euo pipefail
export TZ=UTC
mkdir -p /var/log/lab /run/sshd
rsyslogd
# Record each new inbound TCP connection attempt (SYN without ACK)
tcpdump -l -n -p -tt 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and dst port not 0' 2>/dev/null \
  | gawk -f /opt/connections.awk >> /var/log/lab/connections.json &
exec /usr/sbin/sshd -D

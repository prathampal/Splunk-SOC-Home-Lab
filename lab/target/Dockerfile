# A deliberately weak SSH server. It has no published ports and sits on a network with no way out.
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server rsyslog tcpdump gawk && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash deploy && echo 'deploy:sunshine1' | chpasswd \
 && mkdir -p /run/sshd \
 && printf 'PasswordAuthentication yes\nPermitRootLogin no\nMaxStartups 100\nUseDNS no\n' > /etc/ssh/sshd_config.d/00-lab.conf
COPY rsyslog.conf /etc/rsyslog.conf
COPY start.sh connections.awk /opt/
CMD ["bash", "/opt/start.sh"]

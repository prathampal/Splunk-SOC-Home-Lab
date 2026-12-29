FROM ubuntu:22.04
RUN apt-get update && apt-get install -y --no-install-recommends nmap hydra openssh-client && rm -rf /var/lib/apt/lists/*
COPY passwords.txt simulate.sh /opt/
ENTRYPOINT ["bash", "/opt/simulate.sh"]

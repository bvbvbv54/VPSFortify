FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends bash python3 make shellcheck shfmt openssh-server openssh-client nftables iproute2 sudo curl fail2ban unattended-upgrades procps psmisc ca-certificates && rm -rf /var/lib/apt/lists/*
RUN touch /vpsfortify-disposable && mkdir -p /run/sshd
WORKDIR /work
COPY . /work
RUN find bin scripts -type f -exec chmod 755 {} +
CMD ["make", "check"]

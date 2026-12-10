# Test target of the SSH tests (`crates/ssh/tests`, `tests/e2e-ssh.sh`). Run it only on 127.0.0.1, named `partnerit-...`, and
# remove it after the test. The passwords are visibly fake test values.
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server libpam-google-authenticator \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd
RUN useradd -m -s /bin/bash tester \
    && echo 'tester:fake-ssh-password-0001' | chpasswd \
    && echo 'root:fake-root-password-0002' | chpasswd
COPY sshd_config /etc/ssh/sshd_config.d/partnerit-test.conf
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]

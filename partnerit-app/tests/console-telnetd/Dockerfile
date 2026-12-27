# A real Telnet server for the tests of partnerit-console: busybox telnetd with a login. The password is visibly fake; the test
# publishes the port on 127.0.0.1 only and removes the container.
FROM alpine:latest
RUN apk add --no-cache busybox-extras && adduser -D tester && echo 'tester:test-only-fake-telnet-pw' | chpasswd
EXPOSE 23
CMD ["telnetd", "-F", "-l", "/bin/login"]

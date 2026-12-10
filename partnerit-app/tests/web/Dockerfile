# Test target of the web interface (`crates/web/tests/browser.rs`, later `tests/e2e-web.sh`): the test pages of
# `server.py` over HTTP (8701) and HTTPS (8702). Run it only on 127.0.0.1, named `partnerit-web-...`, and remove it
# after the test. Every password, code and key on the pages is visibly fake.
FROM alpine:latest
RUN apk add --no-cache python3 openssl
# Two self-signed certificates made at build time: `a` is served first, `/control/rotate-cert` switches to `b` (a
# changed certificate for the same origin). Test certificates only.
RUN mkdir -p /srv/cert && for n in a b; do \
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=127.0.0.1" \
            -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
            -keyout /srv/cert/$n-key.pem -out /srv/cert/$n.pem 2>/dev/null; \
    done
COPY server.py /srv/server.py
EXPOSE 8701 8702
CMD ["python3", "-u", "/srv/server.py"]

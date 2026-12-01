FROM alpine:3.20

RUN apk add --no-cache openvpn iptables python3 py3-flask py3-cryptography py3-waitress tini

WORKDIR /app
COPY app/ /app/

ENV DATA_DIR=/data \
    PORT=8080 \
    PYTHONUNBUFFERED=1

VOLUME /data
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["python3", "/app/server.py"]

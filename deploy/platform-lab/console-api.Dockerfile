FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_RETRIES=10 \
    PIP_TIMEOUT=60

WORKDIR /opt/highwall
COPY subprojects/platform /opt/highwall/platform

RUN python -m pip install --no-cache-dir \
      "/opt/highwall/platform[postgres]" \
      /opt/highwall/platform/console-api \
    && addgroup -S highwall \
    && adduser -S -G highwall highwall

USER highwall
EXPOSE 8080

ENTRYPOINT ["highwall-console-api"]
CMD ["--host", "0.0.0.0", "--port", "8080", "--mode", "live"]

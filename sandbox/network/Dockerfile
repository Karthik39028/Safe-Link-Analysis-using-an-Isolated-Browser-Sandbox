FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10002 proxyuser \
    && useradd --uid 10002 --gid 10002 --no-create-home --shell /usr/sbin/nologin proxyuser

WORKDIR /app
COPY policy.py egress_proxy.py /app/

USER 10002:10002
EXPOSE 3128

HEALTHCHECK --interval=10s --timeout=3s --start-period=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3128/health', timeout=2)"

CMD ["python", "/app/egress_proxy.py"]

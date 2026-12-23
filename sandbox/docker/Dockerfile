FROM mcr.microsoft.com/playwright/python:v1.52.0-noble

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/safescope \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN pip install --no-cache-dir --break-system-packages playwright==1.52.0 \
    && groupadd --gid 10001 safescope \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/safescope --shell /usr/sbin/nologin safescope \
    && mkdir -p /app /tmp/safescope-quarantine \
    && chown -R 10001:10001 /app /home/safescope /tmp/safescope-quarantine

COPY runner/inspect_url.py /app/inspect_url.py

USER 10001:10001
WORKDIR /app

ENTRYPOINT ["python", "/app/inspect_url.py"]

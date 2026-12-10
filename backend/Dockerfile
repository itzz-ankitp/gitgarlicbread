FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ghostpaper ./ghostpaper
COPY beacon ./beacon
COPY scripts ./scripts
# non-root runtime; writable state only in the mounted volumes (the root filesystem is read-only in compose)
RUN useradd -r -u 10001 ghost && mkdir -p /data /keys /beacon && chown ghost:ghost /data /keys /beacon && chmod 0700 /keys /beacon
USER 10001:10001
EXPOSE 8000
# Client addresses are resolved by the application from X-Forwarded-For only for GP_TRUSTED_PROXIES.
CMD ["uvicorn", "ghostpaper.main:get_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]

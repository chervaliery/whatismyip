# whatismyip — stdlib-only WSGI app, served by gunicorn in the container.
# The application code has zero third-party deps; gunicorn is a serving concern only.
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py ./

# Run unprivileged (fixed uid for predictable volume ownership later)
RUN useradd --no-create-home --shell /usr/sbin/nologin --uid 10001 appuser
USER appuser

EXPOSE 8000
# app.py exposes the WSGI callable `application`. Access logs to stdout for the
# container log pipeline. Client IP comes from X-Forwarded-For set by the Apache proxy.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", \
     "--forwarded-allow-ips", "*", "--access-logfile", "-", "app:application"]

# whatismyip

"What is my IP" helper page.
Single file, **stdlib only** (no third-party deps), served by **gunicorn** in a
container behind Apache (reverse proxy). The WSGI callable is `application`.

## Endpoints

| Request | Response |
|---|---|
| browser | modern HTML page (IP + geo + request headers) |
| `curl example.com` | the client IP, nothing else |
| `?q=<field>` | one value as plain text (`ip`, `port`, `ua`, `country`, any header name, …) |
| `?json` / `?xml` / `?txt` | full dump in that format |

Geo data comes from the free [ip-api.com](http://ip-api.com) tier, cached 1h
per IP in the system temp dir (rate limit ≈45 req/min).

The client IP is taken from `X-Forwarded-For` (set by the Apache reverse proxy),
falling back to `REMOTE_ADDR` for direct connections — so geo and the `curl`
response stay correct when running behind the proxy.

## Run locally

```bash
python3 app.py            # dev server on http://127.0.0.1:8000
```

## Container

The app ships as a container (`python:3.12-slim` + gunicorn; the app code itself
has no third-party deps — gunicorn is a serving concern only).

```bash
docker build -t whatismyip .
docker run --rm -p 127.0.0.1:9001:8000 whatismyip
```

Apache reverse-proxies the public vhost to `127.0.0.1:9001` and
forwards `X-Forwarded-For`. Deployment is managed by Ansible (see the migration repo).

## Files

- `app.py` — the whole application (WSGI callable `application`)
- `Dockerfile`, `requirements.txt`, `.dockerignore` — container build

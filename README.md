# whatismyip

"What is my IP" helper page.
Single file, **stdlib only** (no third-party deps, so no venv needed),
served by Apache + mod_wsgi.

## Endpoints

| Request | Response |
|---|---|
| browser | modern HTML page (IP + geo + request headers) |
| `curl example.com` | the client IP, nothing else |
| `?q=<field>` | one value as plain text (`ip`, `port`, `ua`, `country`, any header name, …) |
| `?json` / `?xml` / `?txt` | full dump in that format |

Geo data comes from the free [ip-api.com](http://ip-api.com) tier, cached 1h
per IP in the system temp dir (rate limit ≈45 req/min).

## Run locally

```bash
python3 app.py            # dev server on http://127.0.0.1:8000
```

## Deploy

```bash
sudo a2enmod wsgi                 # needs libapache2-mod-wsgi-py3
sudo cp app.py /var/www/ip/app.py
sudo cp ip.conf /etc/apache2/sites-available/ip.conf
sudo a2ensite ip && sudo systemctl reload apache2
```

Edit `app.py` on the server, then `touch /var/www/ip/app.py` (or reload
Apache) to pick up changes — mod_wsgi reloads the daemon on mtime change.


# -*- coding: utf-8 -*-
"""
User connection info — WSGI port of the old index.php.

License: GPL v2 (https://www.gnu.org/licenses/gpl-2.0.html)
Original PHP (C) 2014 Sergey Briskin; Python port 2026.

Stdlib only — no third-party deps, so no venv needed. Served by mod_wsgi
(see ip.conf). The WSGI callable is `application`.

Endpoints:
    ?q=<header|ip|port|geo field>  single value (plain text)
    ?json | ?xml | ?txt            full dump in that format
    curl/libcurl User-Agent        just the client IP
    (default)                      modern HTML page
"""

import hashlib
import html
import json
import os
import re
import secrets
import tempfile
import time
from urllib.error import URLError
from urllib.parse import parse_qs, quote
from urllib.request import Request, urlopen
from xml.sax.saxutils import escape as xml_escape

GEO_FIELDS = ("country", "region", "city", "zip", "coordinates", "timezone",
             "isp", "organization", "asn", "reverse", "mobile", "proxy", "hosting")


def request_headers(environ):
    """All incoming request headers as {Name: value}, reconstructed from HTTP_*."""
    h = {}
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            name = "-".join(w.capitalize() for w in k[5:].split("_"))
            h[name] = v
    return h


def redact_headers(h):
    """Mask sensitive values (the visitor's own, but no need to echo them)."""
    return {
        name: ("present (%d chars)" % len(v)
               if re.fullmatch(r"(?i)cookie|authorization", name) else v)
        for name, v in h.items()
    }


def header_value(h, name):
    """Case-insensitive header lookup; '' when absent."""
    for k, v in h.items():
        if k.lower() == name.lower():
            return v
    return ""


def ip_lookup(ip, _cache={}):
    """
    IP intelligence from ip-api.com (free tier: HTTP only, ~45 req/min).
    Cached per IP for 1h in the temp dir to respect the rate limit, and
    memoized per process-call via _cache.
    Returns the decoded dict, or None on failure.
    # ponytail: 1h file cache + in-memory dict; good enough for a public info page.
    """
    if ip in _cache:
        return _cache[ip]

    fields = ("status,message,country,countryCode,region,regionName,city,zip,"
              "lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting,reverse,query")
    url = "http://ip-api.com/json/%s?fields=%s" % (quote(ip), fields)
    path = os.path.join(tempfile.gettempdir(), "ipinfo_%s.json" % hashlib.sha1(ip.encode()).hexdigest())

    raw = None
    if os.path.isfile(path) and time.time() - os.path.getmtime(path) < 3600:
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except OSError:
            raw = None
    if raw is None:
        try:
            with urlopen(Request(url), timeout=2) as resp:
                raw = resp.read()
            try:
                with open(path, "wb") as f:
                    f.write(raw)
            except OSError:
                pass
        except (URLError, OSError, ValueError):
            raw = None

    try:
        decoded = json.loads(raw) if raw else None
    except (ValueError, TypeError):
        decoded = None
    result = decoded if isinstance(decoded, dict) else None
    _cache[ip] = result
    return result


def ip_information(ip):
    """Human-friendly geo section derived from ip_lookup()."""
    d = ip_lookup(ip)
    if d is None:
        return {"status": "unavailable (lookup failed or timed out)"}
    if d.get("status") != "success":
        return {"status": "no data (%s)" % d.get("message", "private/reserved IP")}

    cc, rc = d.get("countryCode", ""), d.get("region", "")
    as_, asn = d.get("as", ""), d.get("asname", "")
    lat, lon = d.get("lat"), d.get("lon")
    return {
        "country": (d.get("country", "") + (" (%s)" % cc if cc else "")).strip(),
        "region": (d.get("regionName", "") + (" (%s)" % rc if rc else "")).strip(),
        "city": d.get("city", ""),
        "zip": d.get("zip", ""),
        "coordinates": ("%s, %s" % (lat, lon)) if lat is not None and lon is not None else "",
        "timezone": d.get("timezone", ""),
        "isp": d.get("isp", ""),
        "organization": d.get("org", ""),
        "asn": (as_ + (" (%s)" % asn if asn else "")).strip(),
        "reverse": d.get("reverse", ""),
        "mobile": "yes" if d.get("mobile") else "no",
        "proxy": "yes" if d.get("proxy") else "no",
        "hosting": "yes" if d.get("hosting") else "no",
    }


def ip_version(ip):
    if ":" in ip:
        return "IPv6"
    return "IPv4" if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip) else ""


def gather(environ):
    """Build the connection map, alias map and single-value lookup table."""
    headers = redact_headers(request_headers(environ))
    ip = environ.get("REMOTE_ADDR", "")

    xff = header_value(headers, "X-Forwarded-For")
    chain = [p for p in (s.strip() for s in xff.split(",")) if p]
    client_ip = chain[0] if chain else ip

    connection = {
        "ip": ip,
        "ip_version": ip_version(ip),
        "port": environ.get("REMOTE_PORT", ""),
        "client_ip": client_ip,
        "forwarded": " -> ".join(chain),
    }
    aliases = {
        "ua": header_value(headers, "User-Agent"),
        "lang": header_value(headers, "Accept-Language"),
        "mime": header_value(headers, "Accept"),
        "encoding": header_value(headers, "Accept-Encoding"),
        "charset": header_value(headers, "Accept-Charset"),
        "cache": header_value(headers, "Cache-Control"),
        "cookie": header_value(headers, "Cookie"),  # already redacted
        "referer": header_value(headers, "Referer"),
        "real_ip": header_value(headers, "X-Real-IP"),
        "fwd_ip": xff,
        "dnt": header_value(headers, "DNT"),
    }
    lookup = dict(connection)
    lookup.update(aliases)
    for hn, hv in headers.items():
        lookup[hn.lower()] = hv
    return headers, connection, lookup


def parse_query(qs):
    """Mirror the PHP sanitizer: keep [A-Za-z0-9 _-], collapse spaces."""
    raw = parse_qs(qs).get("q", [""])[0]
    return re.sub(r" +", " ", re.sub(r"[^A-Za-z0-9 _-]", " ", raw)).strip()


def text(status, body, start_response, ctype="text/plain; charset=utf-8", nonce=None):
    headers = [("Content-Type", ctype)]
    if nonce:
        headers.append(("Content-Security-Policy",
                        "default-src 'self'; frame-ancestors 'self'; "
                        "style-src 'nonce-%s'; script-src 'nonce-%s';" % (nonce, nonce)))
    body = body.encode("utf-8")
    headers.append(("Content-Length", str(len(body))))
    start_response(status, headers)
    return [body]


def application(environ, start_response):
    headers, connection, lookup = gather(environ)
    ip = connection["client_ip"] or connection["ip"]  # XFF-aware: correct behind the reverse proxy
    qs = parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True)
    field = parse_query(environ.get("QUERY_STRING", ""))
    ua = header_value(headers, "User-Agent")

    # q=<field> -> single value (a geo field triggers the API lookup)
    if "q" in qs and field:
        if field in lookup:
            v = lookup[field]
        elif field in GEO_FIELDS:
            v = ip_information(ip).get(field, "")
        else:
            v = ""
        return text("200 OK", v + "\n" if v else "", start_response)
    # curl/libcurl with no format requested -> just the IP (no API call)
    if not (qs.keys() & {"json", "xml", "txt"}) and re.search(r"(?i)curl|libcurl", ua):
        return text("200 OK", ip, start_response)

    # full output (any format) needs the geo section
    sections = {
        "Connection": connection,
        "IP information": ip_information(ip),
        "Request headers": headers,
    }

    if "txt" in qs:
        out = []
        for title, rows in sections.items():
            out.append("# %s" % title)
            out += ["%s: %s" % (k, v) for k, v in rows.items()]
            out.append("")
        return text("200 OK", "\n".join(out) + "\n", start_response)

    if "xml" in qs:
        def to_xml(tag, rows):
            parts = ["<%s>" % tag]
            for k, v in rows.items():
                name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(k)) or "h"
                if name[0].isdigit():
                    name = "h_" + name
                parts.append("<%s>%s</%s>" % (name, xml_escape(str(v)), name))
            parts.append("</%s>" % tag)
            return "".join(parts)
        body = "<info>%s%s%s</info>" % (
            to_xml("connection", connection),
            to_xml("ip_information", sections["IP information"]),
            to_xml("headers", headers),
        )
        return text("200 OK", body, start_response, "text/xml; charset=utf-8")

    if "json" in qs:
        body = json.dumps({
            "connection": connection,
            "ip_information": sections["IP information"],
            "headers": headers,
        }, indent=2)
        return text("200 OK", body, start_response, "application/json")

    # default: modern HTML
    nonce = secrets.token_hex(10)
    host = header_value(headers, "Host") or environ.get("SERVER_NAME", "")
    return text("200 OK", render_html(sections, nonce, host), start_response,
                "text/html; charset=utf-8", nonce)


def render_html(sections, nonce, host):
    e = lambda s: html.escape(str(s), quote=True)
    ip = sections["Connection"].get("client_ip") or sections["Connection"].get("ip", "")
    cards = []
    for title, rows in sections.items():
        trs = "".join(
            '<tr><th>%s</th><td>%s</td></tr>' % (e(k), e(v)) for k, v in rows.items()
        )
        cards.append('<section class="card"><h2>%s</h2><table>%s</table></section>'
                     % (e(title), trs))
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>What is my IP</title>
<style nonce="{nonce}">
:root, :root[data-theme="dark"] {{
  --bg: #0f1216; --panel: #1a1f26; --line: #2a313b; --fg: #e7ecf2;
  --muted: #8b97a6; --accent: #4aa3ff;
}}
:root[data-theme="light"] {{
  --bg: #f4f6f9; --panel: #ffffff; --line: #e2e6ec; --fg: #1a2027;
  --muted: #68727f; --accent: #0366d6;
}}
@media (prefers-color-scheme: light) {{
  :root:not([data-theme="dark"]) {{
    --bg: #f4f6f9; --panel: #ffffff; --line: #e2e6ec; --fg: #1a2027;
    --muted: #68727f; --accent: #0366d6;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
}}
.wrap {{ max-width: 760px; margin: 0 auto; padding: 24px 16px 48px; }}
#theme {{
  position: fixed; top: 14px; right: 14px; width: 40px; height: 40px;
  border-radius: 50%; border: 1px solid var(--line); background: var(--panel);
  color: var(--fg); font-size: 18px; cursor: pointer; line-height: 1;
}}
.hero {{
  background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
  padding: 28px 24px; text-align: center; margin-bottom: 20px;
}}
.hero .label {{ color: var(--muted); font-size: 13px; text-transform: uppercase; letter-spacing: 1px; }}
.hero .ip {{
  font: 600 clamp(22px, 6vw, 38px)/1.2 ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--accent); margin: 8px 0; word-break: break-all; user-select: all;
}}
.hint {{ color: var(--muted); font-size: 13px; }}
.hint code {{
  background: var(--bg); border: 1px solid var(--line); border-radius: 6px;
  padding: 2px 6px; font-family: ui-monospace, monospace;
}}
.card {{
  background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
  padding: 4px 20px 16px; margin-bottom: 16px;
}}
.card h2 {{ font-size: 15px; letter-spacing: .3px; margin: 16px 2px 8px; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{
  text-align: left; padding: 8px 4px; border-top: 1px solid var(--line);
  vertical-align: top; word-break: break-word;
}}
th {{ color: var(--muted); font-weight: 500; width: 38%; }}
td {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }}
footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 24px; }}
footer a {{ color: var(--muted); }}
</style>
</head>
<body>
<button id="theme" type="button" aria-label="Toggle colour theme"></button>
<div class="wrap">
  <div class="hero">
    <div class="label">Your IP address</div>
    <div class="ip">{ip}</div>
    <div class="hint">From the terminal: <code>curl {host}</code> &middot;
      JSON: <code>?json</code> &middot; one field: <code>?q=country</code></div>
  </div>
  {cards}
  <footer>Formats: <a href="?json">json</a> &middot; <a href="?xml">xml</a> &middot;
    <a href="?txt">txt</a></footer>
</div>
<script nonce="{nonce}">
(function() {{
  var root = document.documentElement, btn = document.getElementById("theme");
  try {{ var saved = localStorage.getItem("theme"); if (saved) root.dataset.theme = saved; }} catch (e) {{}}
  function cur() {{
    return root.dataset.theme ||
      (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  }}
  function paint() {{ btn.textContent = cur() === "dark" ? "☀" : "☽"; }}
  paint();
  btn.addEventListener("click", function() {{
    var next = cur() === "dark" ? "light" : "dark";
    root.dataset.theme = next;
    try {{ localStorage.setItem("theme", next); }} catch (e) {{}}
    paint();
  }});
}})();
</script>
</body>
</html>
""".format(nonce=e(nonce), ip=e(ip), host=e(host or "this-host"), cards="\n  ".join(cards))


if __name__ == "__main__":
    from wsgiref.simple_server import make_server
    print("http://127.0.0.1:8000  (Ctrl-C to stop)")
    make_server("127.0.0.1", 8000, application).serve_forever()


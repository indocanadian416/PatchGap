"""HTTP with timeouts, retries, Retry-After and conditional requests. Standard library only."""
import email.utils
import gzip
import json
import time
import urllib.error
import urllib.request

USER_AGENT = "PatchGap-collector/1.0 (+https://github.com/indocanadian416/PatchGap)"
TIMEOUT = 60
RETRIES = 3


class FeedError(Exception):
    """A feed could not be used this run. The message is for logs and the run issue, never the page."""


class NotModified(Exception):
    """The server answered 304: the cached copy is still current."""


class NotFound(Exception):
    """The server answered 404 (meaningful for PoC-in-GitHub: no entry)."""


def _retry_after(value):
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(value)
            return max(0.0, dt.timestamp() - time.time())
        except (TypeError, ValueError):
            return None


def fetch(url, *, etag=None, last_modified=None, headers=None, timeout=TIMEOUT, retries=RETRIES, sleep=time.sleep):
    """GET url. Returns (body_bytes, response_headers). Raises NotModified, NotFound or FeedError."""
    h = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if etag:
        h["If-None-Match"] = etag
    if last_modified:
        h["If-Modified-Since"] = last_modified
    h.update(headers or {})
    last = None
    for attempt in range(retries + 1):
        if attempt:
            sleep(min(60.0, wait) if (wait := getattr(last, "_wait", None)) is not None else 2 ** attempt * 2)
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                return body, dict(r.headers)
        except urllib.error.HTTPError as e:
            if e.code == 304:
                raise NotModified() from None
            if e.code == 404:
                raise NotFound(url) from None
            last = FeedError(f"HTTP {e.code} from {url}")
            last._wait = _retry_after(e.headers.get("Retry-After")) if e.code in (429, 503) else None
            if e.code in (400, 401, 403) and e.code != 429:
                break  # retrying will not help
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = FeedError(f"{type(e).__name__} for {url}: {e}")
            last._wait = None
    raise last


def fetch_json(url, **kw):
    body, headers = fetch(url, **kw)
    try:
        return json.loads(body), headers
    except (ValueError, UnicodeDecodeError) as e:
        raise FeedError(f"invalid JSON from {url}: {e}") from None

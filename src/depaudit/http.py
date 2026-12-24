"""A small HTTPS client for JSON: timeouts, retries, and errors that are never hidden."""

from __future__ import annotations

import gzip
import json
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from . import __version__
from .models import DepAuditError, clean

_RETRY = {429, 500, 502, 503, 504}


class Client:
    def __init__(self, timeout: float = 30, attempts: int = 4):
        self.timeout = timeout
        self.attempts = attempts
        self.requests = 0

    def get(self, url: str, accept: str = "application/json") -> Optional[Any]:
        """GET a JSON document. None means the server answered 404."""
        return self._send(url, None, accept)

    def post(self, url: str, body: Dict[str, Any]) -> Any:
        return self._send(url, json.dumps(body).encode(), "application/json")

    def _send(self, url: str, body: Optional[bytes], accept: str) -> Optional[Any]:
        headers = {
            "Accept": accept,
            "Accept-Encoding": "gzip",
            "User-Agent": "depaudit/" + __version__,
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        problem: object = ""
        for attempt in range(self.attempts):
            if attempt:
                time.sleep(2 ** (attempt - 1))
            self.requests += 1
            try:
                request = urllib.request.Request(url, data=body, headers=headers)
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    data = response.read()
                    if response.headers.get("Content-Encoding") == "gzip":
                        data = gzip.decompress(data)
                return json.loads(data)
            except urllib.error.HTTPError as error:
                if error.code == 404 and body is None:
                    return None
                problem = "HTTP %d" % error.code
                if error.code not in _RETRY:
                    break
            except (OSError, EOFError, ValueError) as error:
                problem = getattr(error, "reason", None) or error
        raise DepAuditError("request to %s failed: %s" % (clean(url), clean(problem)))

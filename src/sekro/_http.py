"""HTTP transport: auth, the response envelope, error mapping, retries and logging.

Logs (``logging.getLogger("sekro")``) carry the method, the route template (never a ``customer_ref`` or other id from
the path), the status and the duration in ms. Never a header, a query string or a body.
"""

from __future__ import annotations

import enum
import json
import logging
import random
import re
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote

import httpx

from ._version import __version__
from .errors import APIError, TransportError, api_error

logger = logging.getLogger("sekro")

DEFAULT_BASE_URL = "https://sekro-business.bhtapp.com"
BACKOFF_BASE_SECONDS = 0.5
BACKOFF_CAP_SECONDS = 8.0
MAX_RETRY_AFTER_SECONDS = 60.0


class Retry(enum.Enum):
    """Which failures a call may be retried on."""

    NONE = "none"
    #: Safe / idempotent calls: 429, 5xx and connection errors.
    SAFE = "safe"
    #: Non-idempotent calls (``verifications.create``): 429, and a connection error before the request was sent.
    BEFORE_SEND = "before_send"


# Errors raised before any byte of the request reached the server.
_BEFORE_SEND_ERRORS: tuple[type[Exception], ...] = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)


def path_segment(value: str) -> str:
    """Percent-encodes a value for use as one path segment."""
    return quote(value, safe="")


def _retry_after(response: httpx.Response) -> float | None:
    raw = response.headers.get("Retry-After")
    if raw is None:
        return None
    try:
        value = float(raw.strip())
    except ValueError:
        return None  # an HTTP date: treated as absent (the API sends seconds)
    return max(0.0, value)


_CUSTOMER_PATH = re.compile(r"^/v1/customers/[^/]+")
_SDK_HOSTS: set[str] = set()
_FILTER_LOCK = threading.Lock()


class _RedactSDKURLs(logging.Filter):
    """httpx logs every request URL at INFO (``HTTP Request: GET https://…/v1/customers/<ref>/consent``). For requests
    to a host this SDK talks to, the ``customer_ref`` path segment and the query string are replaced before the record
    is formatted, so enabling INFO logs never writes a ``customer_ref``."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and record.args:
            record.args = tuple(_redact_arg(a) for a in record.args)
        return True


def _redact_arg(value: object) -> object:
    if isinstance(value, httpx.URL) and value.host in _SDK_HOSTS:
        path = _CUSTOMER_PATH.sub("/v1/customers/{customer_ref}", value.path)
        return f"{value.scheme}://{value.netloc.decode('ascii', 'replace')}{path}"
    return value


def _install_redaction(host: str) -> None:
    with _FILTER_LOCK:
        _SDK_HOSTS.add(host)
        httpx_logger = logging.getLogger("httpx")
        if not any(isinstance(f, _RedactSDKURLs) for f in httpx_logger.filters):
            httpx_logger.addFilter(_RedactSDKURLs())


class HTTP:
    def __init__(
        self,
        api_key: str,
        *,
        base_url: str,
        timeout: float,
        max_retries: int,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
    ) -> None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("api_key is required")
        if max_retries < 0:
            raise ValueError("max_retries must be ≥ 0")
        self.max_retries = max_retries
        self._sleep = sleep
        self._rng = rng or random.SystemRandom()
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            headers={
                "Authorization": f"Bearer {api_key.strip()}",
                "User-Agent": f"sekro-python/{__version__}",
                "Accept": "application/json",
            },
        )
        _install_redaction(self._client.base_url.host)

    def close(self) -> None:
        self._client.close()

    def __repr__(self) -> str:
        return f"HTTP(base_url={str(self._client.base_url)!r})"

    def _backoff(self, attempt: int) -> float:
        """Exponential backoff with full jitter: uniform(0, min(cap, base · 2^attempt))."""
        return self._rng.uniform(0.0, min(BACKOFF_CAP_SECONDS, BACKOFF_BASE_SECONDS * (2**attempt)))

    def request(
        self,
        method: str,
        path: str,
        *,
        route: str,
        retry: Retry,
        json_body: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> tuple[int, Any]:
        """Sends a request; returns ``(status, data)`` of a success envelope, or raises.

        ``route`` is the path template used in logs (``/v1/customers/{customer_ref}/consent``)."""
        attempt = 0
        while True:
            started = time.monotonic()
            try:
                response = self._client.request(
                    method,
                    path,
                    json=json_body,
                    params={k: v for k, v in (params or {}).items() if v is not None} or None,
                )
            except httpx.TransportError as exc:
                elapsed = int((time.monotonic() - started) * 1000)
                before_send = isinstance(exc, _BEFORE_SEND_ERRORS)
                logger.info("%s %s failed (%s) %dms", method, route, type(exc).__name__, elapsed)
                may_retry = retry is Retry.SAFE or (retry is Retry.BEFORE_SEND and before_send)
                if may_retry and attempt < self.max_retries:
                    self._sleep(self._backoff(attempt))
                    attempt += 1
                    continue
                raise TransportError(f"{type(exc).__name__} during {method} {route}", before_send=before_send) from None
            elapsed = int((time.monotonic() - started) * 1000)
            logger.info("%s %s %d %dms", method, route, response.status_code, elapsed)
            if response.status_code < 400:
                return response.status_code, self._data(response, method, route)
            error = self._error(response)
            if attempt < self.max_retries and retry is not Retry.NONE:
                delay: float | None = None
                if response.status_code == 429:
                    after = _retry_after(response)
                    if after is None:
                        delay = self._backoff(attempt)
                    elif after <= MAX_RETRY_AFTER_SECONDS:
                        delay = after
                elif response.status_code >= 500 and retry is Retry.SAFE:
                    delay = self._backoff(attempt)
                if delay is not None:
                    self._sleep(delay)
                    attempt += 1
                    continue
            raise error

    @staticmethod
    def _json(response: httpx.Response) -> Any:
        try:
            return response.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

    def _data(self, response: httpx.Response, method: str, route: str) -> Any:
        body = self._json(response)
        if not isinstance(body, dict) or body.get("status") != "success":
            raise APIError(
                response.status_code,
                "invalid_response",
                f"unexpected response to {method} {route}",
                request_id=response.headers.get("X-Request-ID"),
            )
        return body.get("data")

    def _error(self, response: httpx.Response) -> APIError:
        body = self._json(response)
        request_id = response.headers.get("X-Request-ID")
        retry_after = _retry_after(response)
        if isinstance(body, dict) and isinstance(body.get("data"), dict) and body["data"].get("error_code"):
            data = body["data"]
            message = body.get("message")
            return api_error(
                response.status_code,
                str(data["error_code"]),
                message if isinstance(message, str) else "",
                data.get("details"),
                request_id,
                retry_after,
            )
        fallback = {429: "rate_limited", 503: "upstream_unavailable"}.get(response.status_code, "http_error")
        return api_error(response.status_code, fallback, f"HTTP {response.status_code}", None, request_id, retry_after)

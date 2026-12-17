"""Bounded recursive HTTP path discovery with status filtering and rate control."""
from __future__ import annotations

import logging
import math
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter

from .scan_config import ScanCancelled, ScanContext, ScanTimedOut, validate_scan_target

logger = logging.getLogger(__name__)
DEFAULT_STATUS_CODES = (200, 201, 202, 204, 301, 302, 307, 308, 401, 403)
MAX_THREADS = 64
MAX_PATHS = 10000
MAX_WORDLIST_BYTES = 2 * 1024 * 1024
MAX_WORDLIST_ENTRIES = 10000
MAX_DEPTH = 5


class WebEnumerator:
    def __init__(
        self,
        base_url: str,
        wordlist_path: str,
        max_threads: int = 20,
        max_depth: int = 1,
        request_rate: float = 10.0,
        max_paths: int = 2000,
        timeout: float = 5.0,
        status_codes: Iterable[int] = DEFAULT_STATUS_CODES,
        scan_context: Optional[ScanContext] = None,
    ) -> None:
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("base_url must be a non-empty string")
        raw_base_url = base_url.strip()
        if not isinstance(wordlist_path, (str, os.PathLike)):
            raise ValueError("wordlist_path must be a filesystem path")
        raw_wordlist_path = os.fspath(wordlist_path)
        if not isinstance(raw_wordlist_path, str) or not raw_wordlist_path.strip() or "\x00" in raw_wordlist_path:
            raise ValueError("wordlist_path must be a non-empty valid filesystem path")
        validate_scan_target(raw_base_url, allow_cidr=False)
        parsed = urlsplit(raw_base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url must be a valid HTTP or HTTPS URL")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("base_url must not contain embedded credentials")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("base_url contains an invalid port") from exc
        for value, label, lower, upper in (
            (max_threads, "max_threads", 1, MAX_THREADS),
            (max_depth, "max_depth", 0, MAX_DEPTH),
            (max_paths, "max_paths", 1, MAX_PATHS),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{label} must be an integer between {lower} and {upper}")
        if not 1 <= max_threads <= MAX_THREADS:
            raise ValueError(f"max_threads must be between 1 and {MAX_THREADS}")
        if not 0 <= max_depth <= MAX_DEPTH:
            raise ValueError(f"max_depth must be between 0 and {MAX_DEPTH}")
        if not 1 <= max_paths <= MAX_PATHS:
            raise ValueError(f"max_paths must be between 1 and {MAX_PATHS}")
        if (
            isinstance(request_rate, bool)
            or not isinstance(request_rate, (int, float))
            or isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
        ):
            raise ValueError("request_rate and timeout must be finite numeric values")
        request_rate = float(request_rate)
        timeout = float(timeout)
        if not math.isfinite(request_rate) or not 0.1 <= request_rate <= 100.0:
            raise ValueError("request_rate must be between 0.1 and 100 requests per second")
        if not math.isfinite(timeout) or not 0.1 <= timeout <= 60.0:
            raise ValueError("timeout must be between 0.1 and 60 seconds")
        try:
            raw_codes = list(status_codes)
            if any(isinstance(code, bool) or not isinstance(code, int) for code in raw_codes):
                raise ValueError("status_codes must contain integer HTTP status codes between 100 and 599")
            codes = sorted(set(raw_codes))
        except TypeError as exc:
            raise ValueError("status_codes must contain integer HTTP status codes between 100 and 599") from exc
        if not codes or any(code < 100 or code > 599 for code in codes):
            raise ValueError("status_codes must contain HTTP status codes between 100 and 599")

        self.base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        self.wordlist_path = raw_wordlist_path
        self.max_threads = max_threads
        self.max_depth = max_depth
        self.request_rate = float(request_rate)
        self.max_paths = max_paths
        self.timeout = float(timeout)
        self.status_codes = set(codes)
        self.found_paths: List[Dict[str, Any]] = []
        self.errors: List[Dict[str, str]] = []
        self._rate_lock = threading.Lock()
        self._next_request_at = 0.0
        self._local = threading.local()
        if scan_context is not None and not isinstance(scan_context, ScanContext):
            raise TypeError("scan_context must be a ScanContext")
        self.scan_context = scan_context or ScanContext()
        self._sessions: List[requests.Session] = []
        self._sessions_lock = threading.Lock()

    def load_wordlist(self) -> List[str]:
        path = Path(self.wordlist_path).expanduser()
        try:
            if path.is_symlink() or not path.is_file():
                raise OSError("wordlist must be a regular, non-symlink file")
            if path.stat().st_size > MAX_WORDLIST_BYTES:
                self.errors.append({
                    "category": "wordlist_too_large",
                    "message": f"wordlist exceeds {MAX_WORDLIST_BYTES} bytes",
                })
                return []
            items: List[str] = []
            seen: Set[str] = set()
            with path.open("r", encoding="utf-8", errors="strict") as stream:
                for line in stream:
                    value = line.strip().lstrip("/")
                    if not value or value.startswith("#") or "://" in value:
                        continue
                    if len(value) > 256 or any(ord(char) < 32 or ord(char) == 127 for char in value):
                        continue
                    if "\\" in value or any(part == ".." for part in value.split("/")):
                        continue
                    if value not in seen:
                        seen.add(value)
                        items.append(value)
                    if len(items) >= MAX_WORDLIST_ENTRIES:
                        self.errors.append({
                            "category": "wordlist_entry_limit",
                            "message": f"wordlist was limited to {MAX_WORDLIST_ENTRIES} entries",
                        })
                        break
            return items
        except UnicodeError as exc:
            logger.error("Wordlist is not valid UTF-8 (%s)", type(exc).__name__)
            self.errors.append({
                "category": "wordlist_encoding_error",
                "message": "wordlist must contain valid UTF-8 text",
            })
            return []
        except OSError as exc:
            logger.error("Unable to read wordlist (%s)", type(exc).__name__)
            self.errors.append({"category": "wordlist_error", "message": type(exc).__name__})
            return []

    def _wait_for_rate_slot(self) -> None:
        self.scan_context.check()
        interval = 1.0 / self.request_rate
        with self._rate_lock:
            now = time.monotonic()
            slot = max(now, self._next_request_at)
            self._next_request_at = slot + interval
        delay = slot - now
        if delay > 0 and self.scan_context.cancel_event.wait(delay):
            self.scan_context.check()
        self.scan_context.check()

    def _request_timeout(self) -> float:
        return self.scan_context.bounded_timeout(self.timeout)

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers.update({"User-Agent": "SpectraScan/2.5.0"})
            adapter = HTTPAdapter(pool_connections=1, pool_maxsize=1, max_retries=0, pool_block=True)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            self._local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    def close(self) -> None:
        """Close all per-worker HTTP sessions and release pooled sockets."""
        with self._sessions_lock:
            sessions, self._sessions = self._sessions, []
        for session in sessions:
            try:
                session.close()
            except requests.RequestException:
                logger.debug("Unable to close web-enumerator session", exc_info=True)

    def _url(self, path: str) -> str:
        # Keep all requests on the explicitly supplied origin.
        return f"{self.base_url}/{path.lstrip('/')}"

    @staticmethod
    def _is_directory(path: str) -> bool:
        leaf = path.rstrip("/").rsplit("/", 1)[-1]
        return path.endswith("/") or "." not in leaf

    def check_path(self, path: str, depth: int = 0) -> Optional[Dict[str, Any]]:
        url = self._url(path)
        try:
            self._wait_for_rate_slot()
            response = self._session().head(
                url, timeout=self._request_timeout(), allow_redirects=False
            )
            if response.status_code in {405, 501}:
                response.close()
                self._wait_for_rate_slot()
                response = self._session().get(
                    url, timeout=self._request_timeout(), allow_redirects=False, stream=True
                )
            try:
                if response.status_code not in self.status_codes:
                    return None
                return {
                    "path": path, "status": response.status_code, "url": url,
                    "content_type": response.headers.get("Content-Type"),
                    "content_length": response.headers.get("Content-Length"),
                    "depth": depth,
                }
            finally:
                response.close()
        except ScanTimedOut as exc:
            with self._rate_lock:
                if not any(item.get("category") == "scan_timeout" for item in self.errors):
                    self.errors.append({"category": "scan_timeout", "message": str(exc)})
            return None
        except ScanCancelled as exc:
            with self._rate_lock:
                if not any(item.get("category") == "scan_cancelled" for item in self.errors):
                    self.errors.append({"category": "scan_cancelled", "message": str(exc)})
            return None
        except requests.RequestException as exc:
            with self._rate_lock:
                self.errors.append({"category": "request_error", "message": type(exc).__name__})
            return None

    def run(self) -> List[Dict[str, Any]]:
        self.found_paths = []
        self.errors = []
        self.scan_context.start()
        try:
            initial = self.load_wordlist()
            if not initial:
                return []
            seen: Set[str] = set()
            frontier: List[Tuple[str, int]] = [(path, 0) for path in initial[:self.max_paths]]
            requests_made = 0

            while frontier and requests_made < self.max_paths:
                try:
                    self.scan_context.check()
                except ScanTimedOut as exc:
                    self.errors.append({"category": "scan_timeout", "message": str(exc)})
                    break
                except ScanCancelled as exc:
                    self.errors.append({"category": "scan_cancelled", "message": str(exc)})
                    break
                current = []
                for path, depth in frontier:
                    if path not in seen and requests_made + len(current) < self.max_paths:
                        seen.add(path)
                        current.append((path, depth))
                if not current:
                    break
                requests_made += len(current)
                with ThreadPoolExecutor(max_workers=min(self.max_threads, len(current))) as pool:
                    rows = list(pool.map(lambda item: self.check_path(item[0], item[1]), current))
                found = [row for row in rows if row is not None]
                self.found_paths.extend(found)
                next_frontier: List[Tuple[str, int]] = []
                if self.max_depth:
                    for row in found:
                        depth = int(row["depth"])
                        path = str(row["path"])
                        if depth >= self.max_depth or not self._is_directory(path):
                            continue
                        prefix = path.rstrip("/") + "/"
                        for word in initial:
                            child = prefix + word
                            if child not in seen and requests_made + len(next_frontier) < self.max_paths:
                                next_frontier.append((child, depth + 1))
                frontier = next_frontier

            self.found_paths.sort(key=lambda row: (row["path"].casefold(), row["status"]))
            return list(self.found_paths)
        finally:
            self.close()

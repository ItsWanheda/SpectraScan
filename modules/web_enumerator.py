"""Bounded recursive HTTP path discovery with status filtering and rate control."""
from __future__ import annotations

import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

import requests

logger = logging.getLogger(__name__)
DEFAULT_STATUS_CODES = (200, 201, 202, 204, 301, 302, 307, 308, 401, 403)
MAX_THREADS = 64
MAX_PATHS = 10000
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
    ) -> None:
        parsed = urlsplit(str(base_url).strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url must be a valid HTTP or HTTPS URL")
        if parsed.username or parsed.password:
            raise ValueError("base_url must not contain embedded credentials")
        if isinstance(max_threads, bool) or not 1 <= int(max_threads) <= MAX_THREADS:
            raise ValueError(f"max_threads must be between 1 and {MAX_THREADS}")
        if isinstance(max_depth, bool) or not 0 <= int(max_depth) <= MAX_DEPTH:
            raise ValueError(f"max_depth must be between 0 and {MAX_DEPTH}")
        if isinstance(max_paths, bool) or not 1 <= int(max_paths) <= MAX_PATHS:
            raise ValueError(f"max_paths must be between 1 and {MAX_PATHS}")
        if not 0.1 <= float(request_rate) <= 100.0:
            raise ValueError("request_rate must be between 0.1 and 100 requests per second")
        if not 0.1 <= float(timeout) <= 60.0:
            raise ValueError("timeout must be between 0.1 and 60 seconds")
        codes = sorted(set(int(code) for code in status_codes))
        if not codes or any(code < 100 or code > 599 for code in codes):
            raise ValueError("status_codes must contain HTTP status codes between 100 and 599")

        self.base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        self.wordlist_path = str(wordlist_path)
        self.max_threads = int(max_threads)
        self.max_depth = int(max_depth)
        self.request_rate = float(request_rate)
        self.max_paths = int(max_paths)
        self.timeout = float(timeout)
        self.status_codes = set(codes)
        self.found_paths: List[Dict[str, Any]] = []
        self.errors: List[Dict[str, str]] = []
        self._rate_lock = threading.Lock()
        self._next_request_at = 0.0
        self._local = threading.local()

    def load_wordlist(self) -> List[str]:
        try:
            with open(self.wordlist_path, "r", encoding="utf-8", errors="replace") as stream:
                items = []
                for line in stream:
                    path = line.strip().lstrip("/")
                    if not path or path.startswith("#") or "://" in path:
                        continue
                    if any(part == ".." for part in path.split("/")):
                        continue
                    items.append(path)
                return list(dict.fromkeys(items))
        except OSError as exc:
            logger.error("Unable to read wordlist (%s)", type(exc).__name__)
            self.errors.append({"category": "wordlist_error", "message": type(exc).__name__})
            return []

    def _wait_for_rate_slot(self) -> None:
        interval = 1.0 / self.request_rate
        with self._rate_lock:
            now = time.monotonic()
            slot = max(now, self._next_request_at)
            self._next_request_at = slot + interval
        delay = slot - now
        if delay > 0:
            time.sleep(delay)

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers.update({"User-Agent": "SpectraScan/2.4.0"})
            self._local.session = session
        return session

    def _url(self, path: str) -> str:
        # Keep all requests on the explicitly supplied origin.
        return f"{self.base_url}/{path.lstrip('/')}"

    @staticmethod
    def _is_directory(path: str) -> bool:
        leaf = path.rstrip("/").rsplit("/", 1)[-1]
        return path.endswith("/") or "." not in leaf

    def check_path(self, path: str, depth: int = 0) -> Optional[Dict[str, Any]]:
        url = self._url(path)
        self._wait_for_rate_slot()
        try:
            response = self._session().head(
                url, timeout=self.timeout, allow_redirects=False
            )
            if response.status_code in {405, 501}:
                response.close()
                self._wait_for_rate_slot()
                response = self._session().get(
                    url, timeout=self.timeout, allow_redirects=False, stream=True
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
        except requests.RequestException as exc:
            with self._rate_lock:
                self.errors.append({"category": "request_error", "message": type(exc).__name__})
            return None

    def run(self) -> List[Dict[str, Any]]:
        self.found_paths = []
        self.errors = []
        initial = self.load_wordlist()
        if not initial:
            return []
        seen: Set[str] = set()
        frontier: List[Tuple[str, int]] = [(path, 0) for path in initial[:self.max_paths]]
        requests_made = 0

        while frontier and requests_made < self.max_paths:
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

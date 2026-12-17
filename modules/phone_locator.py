#!/usr/bin/env python3
"""NumVerify-backed phone metadata lookup with explicit failure exit codes."""
from __future__ import annotations

import os
import sys
from typing import Any, Dict

import requests


class color:
    YELLOW = "\033[93m"
    END = "\033[0m"


def lookup_phone(number: str, api_key: str | None = None, timeout: float = 10.0) -> Dict[str, Any]:
    value = str(number or "").strip()
    key = (api_key if api_key is not None else os.environ.get("NUMVERIFY_KEY", "")).strip()
    if not value:
        return {"ok": False, "error": "A non-empty phone number is required."}
    if not key:
        return {"ok": False, "error": "NUMVERIFY_KEY is not configured."}
    try:
        response = requests.get(
            "https://apilayer.net/api/validate",
            params={
                "access_key": key, "number": value,
                "country_code": "", "format": 1,
            },
            timeout=min(max(float(timeout), 0.1), 30.0),
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            return {"ok": False, "error": "Phone provider returned an invalid response."}
        if payload.get("success") is False:
            # Provider error messages can include request metadata; never expose keys/URLs.
            error = payload.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            return {"ok": False, "error": "Phone provider rejected the lookup.", "provider_code": code}
        if payload.get("valid") is not True:
            return {"ok": False, "error": "The provider could not validate this phone number."}
        return {
            "ok": True, "number": value,
            "country_code": payload.get("country_code") or "",
            "country_name": payload.get("country_name") or "",
            "location": payload.get("location") or "",
            "carrier": payload.get("carrier") or "",
            "line_type": payload.get("line_type"),
        }
    except (requests.RequestException, ValueError, TypeError) as exc:
        return {"ok": False, "error": f"Phone lookup failed: {type(exc).__name__}"}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(f"Usage: python {sys.argv[0]} <phone_number>", file=sys.stderr)
        return 2
    result = lookup_phone(args[0])
    if not result.get("ok"):
        print(result.get("error", "Phone lookup failed."), file=sys.stderr)
        return 3
    print(f" - Getting Country [{'OK' if result['country_code'] else 'FAILED'}]")
    print(f" - Getting Country Name [{'OK' if result['country_name'] else 'FAILED'}]")
    print(f" - Getting Location [{'OK' if result['location'] else 'FAILED'}]")
    print(f" - Getting Carrier [{'OK' if result['carrier'] else 'FAILED'}]")
    print(f" - Getting Line Type [{'OK' if result['line_type'] else 'FAILED'}]")
    print(f"\n{color.YELLOW}[+] Information Output{color.END}")
    print("--------------------------------------")
    for key, label in (
        ("number", "Phone number"), ("country_code", "Country"),
        ("country_name", "Country Name"), ("location", "Location"),
        ("carrier", "Carrier"), ("line_type", "Line type"),
    ):
        print(f" - {label}: {result.get(key) or 'Unknown'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

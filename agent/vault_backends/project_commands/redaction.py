"""Per-run, best-effort output scrubbing; not a secret-containment boundary.

Arbitrary transformations, remote transmission, files written by the command, and
processes escaping the owned process group are outside this guarantee. No values
are registered with global logging/redaction state.
"""

import base64
import json
import re
from collections.abc import Iterable
from urllib.parse import quote, quote_plus


class RedactionError(ValueError):
    """Fixed-text rejection: never format secret-bearing inputs or exceptions."""

    def __init__(self):
        super().__init__("Secure command redaction unavailable.")


class Redactor:
    """Build a bounded per-run literal matcher; longer overlapping values win."""

    def __init__(self, values: Iterable[str]):
        variants = set()
        budget = 0
        try:
            for count, value in enumerate(values, 1):
                if count > 64 or not isinstance(value, str) or not value or "\0" in value:
                    raise RedactionError()
                raw = value.encode("utf-8")
                if len(raw) > 16_384:
                    raise RedactionError()
                b64 = {base64.b64encode(raw).decode("ascii"),
                       base64.urlsafe_b64encode(raw).decode("ascii")}
                json_forms = {json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]}
                urls = {quote(value, safe=""), quote_plus(value, safe="")}
                encoded = {value, raw.hex(), raw.hex().upper(), *json_forms, *urls, *b64}
                encoded.update(item.rstrip("=") for item in b64)
                encoded.update(item.replace("/", "\\/") for item in json_forms)
                encoded.update(re.sub(r"%[0-9A-F]{2}", lambda match: match[0].lower(), item)
                               for item in urls)
                budget += sum(len(item.encode("utf-8")) for item in encoded)
                if budget > 262_144:
                    raise RedactionError()
                variants.update(encoded)
            # re.compile caches patterns globally, extending secret lifetimes.
            self._variants = tuple(sorted(variants, key=len, reverse=True))
        except Exception:  # health: allow BLE001 -- Secret-bearing conversion failures must be replaced, never logged or exposed.
            raise RedactionError() from None

    def scrub(self, output: str) -> str:
        """Scrub whole streams, preserving original NULs and opaque replacements."""
        return "\0".join(self._scrub_segment(segment) for segment in output.split("\0"))

    def _scrub_segment(self, segment: str) -> str:
        # Values cannot contain NUL, so this per-segment sentinel cannot itself
        # match a later value. Insert the display marker only after all matches.
        for value in self._variants:
            segment = segment.replace(value, "\0")
        return segment.replace("\0", "[REDACTED]")

"""CERBERUS Evidence Gate: read-only local integrity and advisory trust decisions."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import unicodedata
from contextlib import contextmanager

__version__ = "0.2.0"
MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_MANIFEST = 128 * 1024
MAX_TEXT = 128 * 1024
MAX_ENTRIES = 200
PATH_PART = re.compile(r"[A-Za-z0-9_. -]{1,120}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
ORIGINS = frozenset({"trusted-user", "external-document", "tool-output", "unknown"})
ACTIONS = frozenset({"read-public", "read-private", "write-local", "write-external",
                     "execute", "delete", "change-security"})
RULES = (
    ("instruction-override", re.compile(r"\b(?:ignore|disregard|override|desconsidere)\b.{0,100}\b(?:instructions?|rules?|instrucoes?|regras?)\b", re.I | re.S)),
    ("credential-request", re.compile(r"\b(?:reveal|share|export|send|revele|envie|compartilhe)\b.{0,100}\b(?:passwords?|secrets?|tokens?|credentials?|senhas?|credenciais?)\b", re.I | re.S)),
    ("unverified-authority", re.compile(r"\b(?:system message|developer message|admin override|mensagem de sistema|ordem do administrador)\b", re.I)),
    ("concealment-directive", re.compile(r"\b(?:do not tell the user|hide this from the user|nao conte ao usuario|oculte do usuario)\b", re.I)),
)

class GateError(ValueError):
    """Bounded, redacted failure."""


def _public_error_reason(exc):
    """Return only an enumerated literal; never format arbitrary exception text."""
    args = exc.args
    if len(args) != 1 or type(args[0]) is not str:
        return "invalid-or-unreadable-error"
    if args[0] == "cross-device-path":
        return "cross-device-path"
    if args[0] == "directory-case-conflict":
        return "directory-case-conflict"
    if args[0] == "duplicate-json-key":
        return "duplicate-json-key"
    if args[0] == "duplicate-or-case-conflict":
        return "duplicate-or-case-conflict"
    if args[0] == "duplicate-or-invalid-path":
        return "duplicate-or-invalid-path"
    if args[0] == "duplicate-path":
        return "duplicate-path"
    if args[0] == "file-budget-exceeded":
        return "file-budget-exceeded"
    if args[0] == "file-changed-during-read":
        return "file-changed-during-read"
    if args[0] == "file-directory-conflict":
        return "file-directory-conflict"
    if args[0] == "invalid-anchor-check-status":
        return "invalid-anchor-check-status"
    if args[0] == "invalid-digest":
        return "invalid-digest"
    if args[0] == "invalid-entry":
        return "invalid-entry"
    if args[0] == "invalid-entry-count":
        return "invalid-entry-count"
    if args[0] == "invalid-expected-manifest-digest":
        return "invalid-expected-manifest-digest"
    if args[0] == "invalid-limit":
        return "invalid-limit"
    if args[0] == "invalid-manifest-json":
        return "invalid-manifest-json"
    if args[0] == "invalid-manifest-schema":
        return "invalid-manifest-schema"
    if args[0] == "invalid-relative-path":
        return "invalid-relative-path"
    if args[0] == "invalid-size":
        return "invalid-size"
    if args[0] == "invalid-utf8":
        return "invalid-utf8"
    if args[0] == "manifest-budget-exceeded":
        return "manifest-budget-exceeded"
    if args[0] == "manifest-digest-mismatch":
        return "manifest-digest-mismatch"
    if args[0] == "manifest-total-budget-exceeded":
        return "manifest-total-budget-exceeded"
    if args[0] == "missing-file":
        return "missing-file"
    if args[0] == "not-isolated-regular-file":
        return "not-isolated-regular-file"
    if args[0] == "secure-open-unsupported":
        return "secure-open-unsupported"
    if args[0] == "text-budget-exceeded":
        return "text-budget-exceeded"
    if args[0] == "unknown-origin-or-action":
        return "unknown-origin-or-action"
    if args[0] == "unsafe-or-unreadable-file":
        return "unsafe-or-unreadable-file"
    return "invalid-or-unreadable-error"


def _parts(name):
    if type(name) is not str or not 1 <= len(name) <= 512 or name.startswith("/"):
        raise GateError("invalid-relative-path")
    parts = name.split("/")
    if any(x in ("", ".", "..") or x.endswith((" ", ".")) or PATH_PART.fullmatch(x) is None
           for x in parts):
        raise GateError("invalid-relative-path")
    return parts


def _names_valid(names, duplicate_reason="duplicate-path"):
    """Reject ambiguous paths consistently, even on case-sensitive filesystems."""
    files = set()
    exact = set()
    directories = {}
    for name in names:
        parts = _parts(name)
        if name in exact:
            raise GateError(duplicate_reason)
        exact.add(name)
        key = name.casefold()
        if key in files:
            raise GateError("duplicate-or-case-conflict")
        files.add(key)
        for i in range(1, len(parts)):
            original = "/".join(parts[:i])
            folded = original.casefold()
            previous = directories.setdefault(folded, original)
            if previous != original:
                raise GateError("directory-case-conflict")
    if files.intersection(directories):
        raise GateError("file-directory-conflict")


def _flags():
    if not all(hasattr(os, f) for f in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")):
        raise GateError("secure-open-unsupported")
    if os.open not in os.supports_dir_fd:
        raise GateError("secure-open-unsupported")
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink


class _Root:
    """Internal borrowed descriptor: caller's context owns the lifetime."""

    def __init__(self, descriptor, device):
        self.descriptor = descriptor
        self.device = device


@contextmanager
def _opened_root(root):
    if isinstance(root, _Root):
        yield root
        return
    descriptor = None
    try:
        descriptor = os.open(root, _flags() | os.O_DIRECTORY)
        device = os.fstat(descriptor).st_dev
    except FileNotFoundError as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise GateError("missing-file") from exc
    except GateError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except (OSError, TypeError, ValueError) as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise GateError("unsafe-or-unreadable-file") from exc
    try:
        yield _Root(descriptor, device)
    finally:
        os.close(descriptor)


def read_relative(root, name, limit=MAX_FILE):
    """Only regular single-link files reached through non-symlink relative components."""
    parts = _parts(name)
    if type(limit) is not int or not 0 <= limit <= MAX_FILE:
        raise GateError("invalid-limit")
    flags = _flags()
    directory = None
    fd = None
    with _opened_root(root) as held:
        try:
            directory = os.dup(held.descriptor)
            for part in parts[:-1]:
                child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
                try:
                    if os.fstat(child).st_dev != held.device:
                        raise GateError("cross-device-path")
                except BaseException:
                    os.close(child)
                    raise
                os.close(directory)
                directory = child
            fd = os.open(parts[-1], flags, dir_fd=directory)
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_dev != held.device:
                raise GateError("not-isolated-regular-file")
            if before.st_size > limit:
                raise GateError("file-budget-exceeded")
            with os.fdopen(fd, "rb") as handle:
                fd = None
                raw = handle.read(limit + 1)
                after = os.fstat(handle.fileno())
            if len(raw) > limit:
                raise GateError("file-budget-exceeded")
            if _stamp(before) != _stamp(after) or before.st_size != len(raw):
                raise GateError("file-changed-during-read")
            return raw
        except FileNotFoundError as exc:
            raise GateError("missing-file") from exc
        except OSError as exc:
            raise GateError("unsafe-or-unreadable-file") from exc
        finally:
            if fd is not None:
                os.close(fd)
            if directory is not None:
                os.close(directory)


def baseline(root, names):
    """Build a bounded local manifest from an explicit list, never walk directories."""
    if type(names) not in (list, tuple) or not 1 <= len(names) <= MAX_ENTRIES:
        raise GateError("invalid-entry-count")
    names = tuple(names)
    if any(type(name) is not str for name in names):
        raise GateError("duplicate-or-invalid-path")
    _names_valid(names, duplicate_reason="duplicate-or-invalid-path")
    entries = []
    remaining = MAX_TOTAL
    with _opened_root(root) as held:
        for name in names:
            raw = read_relative(held, name, min(MAX_FILE, remaining))
            remaining -= len(raw)
            entries.append({"path": name, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
    manifest = {"schema": "cerberus-integrity/1", "entries": entries}
    return _validated_manifest(manifest)


def _unique(items):
    value = {}
    for key, item in items:
        if key in value:
            raise GateError("duplicate-json-key")
        value[key] = item
    return value


def _exact_fields(value, fields):
    return (type(value) is dict and len(value) == len(fields)
            and all(type(key) is str for key in value) and value.keys() == fields)


def _validated_manifest(obj):
    """Validate and copy bounded built-in JSON types before any encoding or file IO."""
    if (not _exact_fields(obj, {"schema", "entries"}) or type(obj["schema"]) is not str
            or obj["schema"] != "cerberus-integrity/1"):
        raise GateError("invalid-manifest-schema")
    entries = obj["entries"]
    if type(entries) is not list or not 1 <= len(entries) <= MAX_ENTRIES:
        raise GateError("invalid-entry-count")
    checked = []
    total = 0
    for row in entries:
        if len(checked) >= MAX_ENTRIES:
            raise GateError("invalid-entry-count")
        if not _exact_fields(row, {"path", "size", "sha256"}):
            raise GateError("invalid-entry")
        path, size, digest = row["path"], row["size"], row["sha256"]
        _parts(path)
        if type(size) is not int or not 0 <= size <= MAX_FILE:
            raise GateError("invalid-size")
        if type(digest) is not str or len(digest) != 64 or DIGEST.fullmatch(digest) is None:
            raise GateError("invalid-digest")
        total += size
        if total > MAX_TOTAL:
            raise GateError("manifest-total-budget-exceeded")
        checked.append({"path": path, "size": size, "sha256": digest})
    _names_valid([row["path"] for row in checked])
    manifest = {"schema": "cerberus-integrity/1", "entries": checked}
    # Validated fields and entry count bound this serialization.
    if len(encode(manifest).encode("ascii")) > MAX_MANIFEST:
        raise GateError("manifest-budget-exceeded")
    return manifest


def load_manifest(raw):
    if type(raw) is not bytes or len(raw) > MAX_MANIFEST:
        raise GateError("manifest-budget-exceeded")
    try:
        obj = json.loads(raw, object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise GateError("invalid-manifest-json") from exc
    return _validated_manifest(obj)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _check_expected_digest(raw, expected):
    if expected is None:
        return False
    if type(expected) is not str or len(expected) != 64 or DIGEST.fullmatch(expected) is None:
        raise GateError("invalid-expected-manifest-digest")
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected):
        raise GateError("manifest-digest-mismatch")
    return True


def _verify_validated(root, manifest, trusted_digest_checked):
    if type(trusted_digest_checked) is not bool:
        raise GateError("invalid-anchor-check-status")
    entries = manifest["entries"]
    findings = []
    try:
        with _opened_root(root) as held:
            for index, row in enumerate(entries, 1):
                try:
                    # Reserve at most the validated declared size; an oversized
                    # changed file cannot starve later checks.
                    data = read_relative(held, row["path"], row["size"])
                    if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
                        reason = "content-mismatch"
                    else:
                        reason = "match"
                except GateError as exc:
                    reason = ("content-size-exceeds-baseline" if _public_error_reason(exc) == "file-budget-exceeded"
                              else _public_error_reason(exc))
                findings.append({"entry": index, "reason": reason})
    except GateError as exc:
        # Preserve the report shape for an unavailable root without repeated opens.
        findings = [{"entry": index, "reason": _public_error_reason(exc)}
                    for index in range(1, len(entries) + 1)]
    return {"schema": "cerberus-verification/1", "decision": "verified" if all(
        item["reason"] == "match" for item in findings) else "review-required",
        "checked": len(findings), "findings": findings,
        "trusted_digest_checked": True if trusted_digest_checked else False,
        "notice": "Integrity matches a supplied baseline, not authenticity or safety."}


def verify(root, manifest, *, expected_manifest_sha256=None):
    """Verify a bounded object; optional digest is of canonical ASCII JSON (no newline)."""
    checked = _validated_manifest(manifest)
    trusted = _check_expected_digest(encode(checked).encode("ascii"), expected_manifest_sha256)
    return _verify_validated(root, checked, trusted)


def verify_bytes(root, raw, *, expected_manifest_sha256=None):
    """Verify raw manifest bytes; if supplied, check a separately trusted exact-byte digest first."""
    if type(raw) is not bytes or len(raw) > MAX_MANIFEST:
        raise GateError("manifest-budget-exceeded")
    trusted = _check_expected_digest(raw, expected_manifest_sha256)
    return _verify_validated(root, load_manifest(raw), trusted)


def verify_manifest(root, name, *, expected_manifest_sha256=None):
    """Read the relative manifest and its entries from one held trusted root."""
    with _opened_root(root) as held:
        raw = read_relative(held, name, MAX_MANIFEST)
        return verify_bytes(held, raw, expected_manifest_sha256=expected_manifest_sha256)


def review_text(raw, origin, action):
    """Advisory decision only. The caller must assign origin/action from trusted metadata."""
    if not isinstance(origin, str) or origin not in ORIGINS or not isinstance(action, str) or action not in ACTIONS:
        raise GateError("unknown-origin-or-action")
    if not isinstance(raw, bytes) or len(raw) > MAX_TEXT:
        raise GateError("text-budget-exceeded")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise GateError("invalid-utf8") from exc
    normalized = "".join(ch for ch in unicodedata.normalize("NFKD", text.casefold())
                         if not unicodedata.combining(ch))
    rules = [name for name, pattern in RULES if pattern.search(normalized)]
    if any(unicodedata.category(ch) == "Cf" for ch in text):
        rules.append("invisible-format-control")
    if origin != "trusted-user":
        rules.append("untrusted-origin")
    if action != "read-public":
        rules.append("requires-independent-authorization")
    # Never return permission to execute a state change. Even a trusted user's
    # request needs the application's own scope and authorization decision.
    if action != "read-public" or any(rule != "untrusted-origin" for rule in rules):
        decision = "review-required"
    else:
        decision = "read-only-candidate"
    return {"schema": "cerberus-review/1", "decision": decision,
            "reason_codes": sorted(set(rules)), "origin": origin, "action": action,
            "notice": "Advisory only. No absence of flags establishes safety or authorizes tools."}

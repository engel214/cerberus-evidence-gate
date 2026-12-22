"""CERBERUS Evidence Gate: read-only local integrity and advisory trust decisions."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import unicodedata

__version__ = "0.1.1"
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


def _parts(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 512 or name.startswith("/"):
        raise GateError("invalid-relative-path")
    parts = name.split("/")
    if any(x in ("", ".", "..") or PATH_PART.fullmatch(x) is None for x in parts):
        raise GateError("invalid-relative-path")
    return parts


def _flags():
    if not all(hasattr(os, f) for f in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")):
        raise GateError("secure-open-unsupported")
    if os.open not in os.supports_dir_fd:
        raise GateError("secure-open-unsupported")
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def read_relative(root, name, limit=MAX_FILE):
    """Only regular single-link files reached through non-symlink relative components."""
    parts = _parts(name)
    if type(limit) is not int or not 0 <= limit <= MAX_FILE:
        raise GateError("invalid-limit")
    flags = _flags()
    directory = None
    fd = None
    try:
        directory = os.open(root, flags | os.O_DIRECTORY)
        device = os.fstat(directory).st_dev
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            if os.fstat(child).st_dev != device:
                os.close(child)
                raise GateError("cross-device-path")
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], flags, dir_fd=directory)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_dev != device:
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
    """Build a local manifest from an explicit bounded list, never walk directories."""
    if not isinstance(names, (list, tuple)) or not 1 <= len(names) <= MAX_ENTRIES:
        raise GateError("invalid-entry-count")
    if any(not isinstance(name, str) for name in names) or len(set(names)) != len(names):
        raise GateError("duplicate-or-invalid-path")
    entries = []
    remaining = MAX_TOTAL
    for name in names:
        raw = read_relative(root, name, min(MAX_FILE, remaining))
        remaining -= len(raw)
        entries.append({"path": name, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
    return {"schema": "cerberus-integrity/1", "entries": entries}


def _unique(items):
    value = {}
    for key, item in items:
        if key in value:
            raise GateError("duplicate-json-key")
        value[key] = item
    return value


def load_manifest(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_MANIFEST:
        raise GateError("manifest-budget-exceeded")
    try:
        obj = json.loads(raw, object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise GateError("invalid-manifest-json") from exc
    if not isinstance(obj, dict) or set(obj) != {"schema", "entries"} or obj["schema"] != "cerberus-integrity/1":
        raise GateError("invalid-manifest-schema")
    entries = obj["entries"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ENTRIES:
        raise GateError("invalid-entry-count")
    seen = set()
    total = 0
    for row in entries:
        if not isinstance(row, dict) or set(row) != {"path", "size", "sha256"}:
            raise GateError("invalid-entry")
        _parts(row["path"])
        if row["path"] in seen:
            raise GateError("duplicate-path")
        seen.add(row["path"])
        if type(row["size"]) is not int or not 0 <= row["size"] <= MAX_FILE:
            raise GateError("invalid-size")
        if not isinstance(row["sha256"], str) or DIGEST.fullmatch(row["sha256"]) is None:
            raise GateError("invalid-digest")
        total += row["size"]
        if total > MAX_TOTAL:
            raise GateError("manifest-total-budget-exceeded")
    return obj


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def verify(root, manifest):
    """Check a validated copy; reports contain indices and reason codes, not names/content."""
    raw = encode(manifest).encode("ascii")
    entries = load_manifest(raw)["entries"]
    findings = []
    for index, row in enumerate(entries, 1):
        try:
            # Reserve at most the validated declared size. A growing file is
            # refused before its contents are read, rather than consuming the
            # budget for later entries. Manifest aggregate size is bounded.
            data = read_relative(root, row["path"], row["size"])
            if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
                reason = "content-mismatch"
            else:
                reason = "match"
        except GateError as exc:
            reason = ('content-size-exceeds-baseline' if str(exc) == 'file-budget-exceeded'
                      else str(exc))
        findings.append({"entry": index, "reason": reason})
    return {"schema": "cerberus-verification/1", "decision": "verified" if all(
        item["reason"] == "match" for item in findings) else "review-required",
        "checked": len(findings), "findings": findings,
        "notice": "Integrity matches a supplied baseline, not authenticity or safety."}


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

import hashlib
import io
import re
import stat
import zipfile
from pathlib import PurePosixPath
from .rules import TOKEN, inspect_file, supported

MIB = 1024 * 1024
MAX_ARCHIVE = 8 * MIB
EXCLUDED = {".git", "node_modules", ".venv", "venv", "__pycache__"}
def members(z):
    entries = z.infolist()
    if len(entries) > 1500:
        raise ValueError("Archive exceeds 1,500 entries.")
    total = 0
    seen = set()
    result = []
    for entry in entries:
        name = entry.orig_filename
        path = name.rstrip("/")
        if (len(name) > 240 or TOKEN.search(name) or not path or any(ord(c) < 32 or ord(c) == 127 for c in name)
                or not re.fullmatch(r"[A-Za-z0-9_./ @()+,=\-]+", name)
                or any(part in {"", ".", ".."} for part in path.split("/"))):
            raise ValueError("Archive contains an unsafe or unsupported filename.")
        key = path.casefold()
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if (key in seen or mode not in {0, stat.S_IFDIR, stat.S_IFREG} or entry.flag_bits & 1
                or entry.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}):
            raise ValueError("Duplicate, encrypted, special or unsupported ZIP entry.")
        seen.add(key)
        total += entry.file_size
        if total > 24 * MIB or entry.file_size > 4 * MIB:
            raise ValueError("Archive exceeds the expanded size limit.")
        if not entry.is_dir():
            result.append(entry)
    return result

def assess(raw, strip_root=False, disabled=frozenset()):
    if not raw or len(raw) > MAX_ARCHIVE:
        raise ValueError("Select a ZIP no larger than 8 MiB.")
    coverage, findings, notes = {}, {}, []
    skipped = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = members(z)
        if strip_root and (not entries or any("/" not in e.filename for e in entries)
                           or len({e.filename.split("/")[0] for e in entries}) != 1):
            raise ValueError("Strip root requires exactly one enclosing folder.")
        for entry in entries:
            path = entry.filename.split("/", 1)[1] if strip_root else entry.filename
            if EXCLUDED.intersection(PurePosixPath(path).parts) or not supported(path):
                skipped += 1
                continue
            if entry.file_size > 512 * 1024:
                notes.append([path, "File exceeds 512 KiB analysis limit"])
                continue
            try:
                body = z.read(entry).decode("utf-8-sig")
                if "\x00" in body:
                    raise UnicodeError
            except UnicodeError:
                notes.append([path, "Binary or non-UTF-8 text"])
                continue
            checks, hits, warnings = inspect_file(path, body)
            coverage[path] = [rule for rule in checks if rule not in disabled]
            if not coverage[path]:
                warnings.append("No active checks covered this file")
            notes.extend([path, warning] for warning in warnings)
            for rule, locations in hits.items():
                if rule in disabled:
                    continue
                findings[path + "|" + rule] = dict(rule=rule, path=path, **locations)
            if len(findings) > 1000:
                raise ValueError("Archive exceeds 1,000 finding groups.")
    return dict(schema=1, engine="0.3.0", digest=hashlib.sha256(raw).hexdigest(), disabled=sorted(disabled),
                coverage=coverage, findings=findings, notes=notes, skipped=skipped)

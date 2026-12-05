"""Private child entry point. Imports finish before input bytes are read."""
import codecs
import json
import os
import socket
import sys
import warnings
import zipfile
import zlib
from .archive import MAX_ARCHIVE, assess
from .isolation import restrict

def main():
    for encoding in ("cp437", "utf-8-sig", "unicode_escape"):
        codecs.lookup(encoding)
    warnings.simplefilter("ignore")
    try:
        restrict()
    except Exception:
        print('{"error":"Linux libseccomp isolation is unavailable."}')
        return 2
    if sys.argv[-1] == "probe":
        denied = []
        for action in (lambda: open("/etc/hostname"), socket.socket, os.fork):
            try:
                action()
            except PermissionError:
                denied.append(True)
            else:
                return 2
        print(json.dumps({"denied": len(denied)}))
        return 0
    try:
        disabled = set(filter(None, os.environ.get("RZ_GUARD_DISABLED_RULES", "").split(",")))
        result = assess(sys.stdin.buffer.read(MAX_ARCHIVE + 1), sys.argv[-1] == "strip", disabled)
        print(json.dumps(result, separators=(",", ":")))
    except (ValueError, zipfile.BadZipFile, RuntimeError, OSError, EOFError, zlib.error, RecursionError) as exc:
        # ZIP error details can contain a member name or untrusted bytes.
        reason = str(exc) if type(exc) is ValueError and str(exc) in PUBLIC_ERRORS else "Archive could not be safely analysed."
        print(json.dumps({"error": reason}))
        return 2
    return 0

PUBLIC_ERRORS = {"Select a ZIP no larger than 8 MiB.", "Archive exceeds 1,500 entries.",
                 "Archive contains an unsafe or unsupported filename.", "Archive exceeds the expanded size limit.",
                 "Duplicate, encrypted, special or unsupported ZIP entry.", "Strip root requires exactly one enclosing folder.",
                 "Archive exceeds 1,000 finding groups."}
if __name__ == "__main__":
    raise SystemExit(main())

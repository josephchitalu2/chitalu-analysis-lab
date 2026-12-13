#!/usr/bin/env python3
"""Offline static triage. Reads bytes only; never loads or executes a sample."""
import argparse
import collections
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

DEFAULT_MAX = 64 * 1024 * 1024
MAX_STRINGS = 200
MAX_STRING_LENGTH = 240
READ_CHUNK = 1024 * 1024


def entropy(data):
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total)
                for n in collections.Counter(data).values())


def coarse_type(data):
    if data.startswith(b"\x7fELF"):
        return "ELF signature"
    if data.startswith(b"MZ"):
        return "DOS MZ signature (PE format not verified)"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP local-file signature"
    if data.startswith(b"%PDF-"):
        return "PDF signature"
    return "Unknown"


def summarize(data, name="sample"):
    strings = []
    for match in re.finditer(rb"[\x20-\x7e]{5,}", data):
        strings.append({
            "offset": match.start(),
            "text": match.group()[:MAX_STRING_LENGTH].decode("ascii"),
            "truncated": len(match.group()) > MAX_STRING_LENGTH,
        })
        if len(strings) == MAX_STRINGS:
            break
    return {
        "schema_version": 1,
        "sample_name": name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "coarse_type": coarse_type(data),
        "shannon_entropy_bits_per_byte": round(entropy(data), 6),
        "ascii_strings": strings,
        "strings_limit": MAX_STRINGS,
        "analysis": "Static bytes only; no execution, uploads or network requests.",
        "limits": "Signatures, strings and entropy do not establish maliciousness.",
    }


def _read_stable_regular_file(path, max_bytes):
    """Open without following symlinks; refuse special, oversized or changing files."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("Symbolic links are not accepted") from None
        raise
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Input must be a regular file")
        if before.st_size > max_bytes:
            raise ValueError("Sample exceeds byte limit")

        chunks = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(descriptor, min(READ_CHUNK, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)

        after = os.fstat(descriptor)
        before_identity = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if total > max_bytes:
            raise ValueError("Sample grew beyond byte limit while reading")
        if before_identity != after_identity or total != before.st_size:
            raise ValueError("Sample changed while it was being read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def analyze_file(path, max_bytes=DEFAULT_MAX):
    data = _read_stable_regular_file(path, max_bytes)
    return summarize(data, Path(path).name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX,
                        help="Maximum bytes to read (default 64 MiB)")
    parser.add_argument("--output", type=Path,
                        help="New JSON report file; existing files are not overwritten")
    args = parser.parse_args()
    try:
        report = analyze_file(args.sample, args.max_bytes)
        result = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as handle:
                handle.write(result)
        else:
            print(result, end="")
    except (OSError, ValueError) as exc:
        parser.exit(2, "Triage failed: " + ascii(str(exc)) + "\n")


if __name__ == "__main__":
    main()

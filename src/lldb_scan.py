import os
import re
import sys

import lldb

OUTPUT = os.path.join(os.path.dirname(__file__), "candidates.txt")
CHUNK_SIZE = 4 * 1024 * 1024
OVERLAP = 128
TOKEN32 = re.compile(rb"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])")
TOKEN32_UTF16LE = re.compile(rb"(?:[0-9A-Fa-f]\x00){32}")
TOKEN32_UTF16BE = re.compile(rb"(?:\x00[0-9A-Fa-f]){32}")
MARKERS = (
    b"encryption_key=",
    b"encryptionkey=",
    b"database_key=",
    b"databasekey=",
    b"db_key=",
    b"dbkey=",
)

candidates = set()
priority = set()


def add_matches(data, prioritize=False):
    for match in TOKEN32.finditer(data):
        token = match.group().decode("ascii")
        candidates.add(token)
        if prioritize:
            priority.add(token)
    for pattern, encoding in (
        (TOKEN32_UTF16LE, "utf-16le"),
        (TOKEN32_UTF16BE, "utf-16be"),
    ):
        for match in pattern.finditer(data):
            token = match.group().decode(encoding)
            candidates.add(token)
            if prioritize:
                priority.add(token)


def scan(process):
    regions = process.GetMemoryRegions()
    for index in range(regions.GetSize()):
        region = lldb.SBMemoryRegionInfo()
        if not regions.GetMemoryRegionAtIndex(index, region):
            continue
        if not region.IsReadable() or not region.IsWritable():
            continue
        base = region.GetRegionBase()
        end = region.GetRegionEnd()
        if end <= base:
            continue

        carry = b""
        address = base
        while address < end:
            length = min(CHUNK_SIZE, end - address)
            error = lldb.SBError()
            data = process.ReadMemory(address, length, error)
            if error.Fail() or not data:
                carry = b""
                address += length
                continue

            combined = carry + data
            add_matches(combined)
            lowered = combined.lower()
            for marker in MARKERS:
                start = 0
                while True:
                    marker_index = lowered.find(marker, start)
                    if marker_index < 0:
                        break
                    window = combined[
                        max(0, marker_index - 128):marker_index + 1024
                    ]
                    add_matches(window, prioritize=True)
                    start = marker_index + len(marker)

            carry = combined[-OVERLAP:]
            address += length

    ordered = sorted(candidates, key=lambda token: (token not in priority, token))
    fd = os.open(OUTPUT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        for token in ordered:
            handle.write(token + "\n")


process = lldb.debugger.GetSelectedTarget().GetProcess()
if not process.IsValid():
    raise RuntimeError("No valid LLDB process")
try:
    scan(process)
finally:
    if process.IsValid():
        detach_error = process.Detach()
        if detach_error.Fail() and sys.exc_info()[0] is None:
            raise RuntimeError("Could not detach from the temporary LINE process")

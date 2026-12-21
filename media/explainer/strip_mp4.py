#!/usr/bin/env python3
"""Clears the creation and modification times and the handler names of an MP4, in place.

usage: strip_mp4.py FILE [FILE ...]
"""
import struct
import sys

CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"udta"}
TIMED = {b"mvhd", b"tkhd", b"mdhd"}


def walk(buf, start, end, depth, report):
    pos = start
    while pos + 8 <= end:
        size, kind = struct.unpack(">I4s", buf[pos:pos + 8])
        header = 8
        if size == 1:
            size = struct.unpack(">Q", buf[pos + 8:pos + 16])[0]
            header = 16
        elif size == 0:
            size = end - pos
        if size < header:
            raise ValueError("bad box size at %d" % pos)
        body = pos + header
        report.append("%s%s %d" % ("  " * depth, kind.decode("latin1"), size))
        if kind in TIMED:
            width = 8 if buf[body] == 1 else 4
            buf[body + 4:body + 4 + 2 * width] = bytes(2 * width)
        elif kind == b"hdlr":
            name = body + 24
            buf[name:pos + size] = bytes(pos + size - name)
        elif kind in CONTAINERS:
            walk(buf, body, pos + size, depth + 1, report)
        pos += size


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for path in sys.argv[1:]:
        with open(path, "rb") as f:
            buf = bytearray(f.read())
        report = []
        walk(buf, 0, len(buf), 0, report)
        with open(path, "wb") as f:
            f.write(buf)
        print(path)
        print("\n".join(report))


if __name__ == "__main__":
    main()

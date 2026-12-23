"""The files of a 7z archive packed with LZMA or LZMA2, read with the standard library only.

Publishers such as UNCTAD hand out their bulk files as 7z. Encrypted archives, other methods and chained filters are
refused; sizes are bounded and every stated checksum is checked."""

from __future__ import annotations

import lzma
import struct
import zlib
from dataclasses import dataclass, field

SIGNATURE = b"7z\xbc\xaf\x27\x1c"
_END, _HEADER, _STREAMS, _FILES, _PACK, _UNPACK, _SUB = 0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0x08
_SIZE, _CRC, _FOLDER, _CODER_SIZE, _COUNT, _EMPTY_STREAM, _NAMES, _ENCODED = (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                                                                             0x11, 0x17)


class SevenZipError(ValueError):
    pass


@dataclass
class _Folder:
    method: bytes
    properties: bytes
    size: int = 0
    crc: int | None = None
    parts: list[int] = field(default_factory=list)
    crcs: list[int | None] = field(default_factory=list)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, count: int) -> bytes:
        if count < 0 or self.at + count > len(self.data):
            raise SevenZipError("the archive header ends early")
        self.at += count
        return self.data[self.at - count:self.at]

    def byte(self) -> int:
        return self.take(1)[0]

    def number(self) -> int:
        first, value, mask = self.byte(), 0, 0x80
        for index in range(8):
            if not first & mask:
                return value | (first & (mask - 1)) << (8 * index)
            value |= self.byte() << (8 * index)
            mask >>= 1
        return value

    def count(self) -> int:
        value = self.number()
        if value > 10_000:
            raise SevenZipError("the archive lists too many parts")
        return value

    def expect(self, kind: int) -> None:
        if self.byte() != kind:
            raise SevenZipError("the archive header has an unknown order")

    def bits(self, count: int) -> list[bool]:
        raw = self.take((count + 7) // 8)
        return [bool(raw[i // 8] & 0x80 >> i % 8) for i in range(count)]

    def checksums(self, count: int) -> list[int | None]:
        known = [True] * count if self.byte() else self.bits(count)
        return [struct.unpack("<I", self.take(4))[0] if k else None for k in known]


def _streams(reader: _Reader) -> tuple[int, list[int], list[_Folder]]:
    position, packed, folders = 0, [], []
    kind = reader.byte()
    if kind == _PACK:
        position, count = reader.number(), reader.count()
        while (kind := reader.byte()) != _END:
            if kind == _SIZE:
                packed = [reader.number() for _ in range(count)]
            elif kind == _CRC:
                reader.checksums(count)
            else:
                raise SevenZipError("the archive header has an unknown part")
        kind = reader.byte()
    if kind == _UNPACK:
        reader.expect(_FOLDER)
        count = reader.count()
        if reader.byte():
            raise SevenZipError("external folder lists are not supported")
        for _ in range(count):
            if reader.number() != 1:
                raise SevenZipError("chained compression methods are not supported")
            flags = reader.byte()
            if flags & 0x90:
                raise SevenZipError("this compression method is not supported")
            method = reader.take(flags & 0x0F)
            folders.append(_Folder(method, reader.take(reader.number()) if flags & 0x20 else b""))
        reader.expect(_CODER_SIZE)
        for folder in folders:
            folder.size = reader.number()
        while (kind := reader.byte()) != _END:
            if kind != _CRC:
                raise SevenZipError("the archive header has an unknown part")
            for folder, crc in zip(folders, reader.checksums(count), strict=True):
                folder.crc = crc
        kind = reader.byte()
    for folder in folders:
        folder.parts, folder.crcs = [folder.size], [folder.crc]
    if kind == _SUB:
        counts = [1] * len(folders)
        kind = reader.byte()
        if kind == _COUNT:
            counts = [reader.count() for _ in folders]
            kind = reader.byte()
        sized = kind == _SIZE
        for folder, count in zip(folders, counts, strict=True):
            sizes = [reader.number() for _ in range(count - 1)] if sized and count else []
            folder.parts = [*sizes, folder.size - sum(sizes)] if count else []
            if any(size < 0 for size in folder.parts):
                raise SevenZipError("the archive states impossible sizes")
            if len(folder.parts) != 1 or folder.crc is None:
                folder.crcs = [None] * count
        if sized:
            kind = reader.byte()
        if kind == _CRC:
            open_parts = [(f, i) for f in folders for i in range(len(f.parts)) if f.crcs[i] is None]
            for (folder, index), crc in zip(open_parts, reader.checksums(len(open_parts)), strict=True):
                folder.crcs[index] = crc
            kind = reader.byte()
        if kind != _END:
            raise SevenZipError("the archive header has an unknown part")
        kind = reader.byte()
    if kind != _END:
        raise SevenZipError("the archive header has an unknown part")
    if len(packed) != len(folders):
        raise SevenZipError("the archive's streams do not match its folders")
    return position, packed, folders


def _dictionary(properties: bytes) -> int:
    code = properties[0]
    if code > 40:
        raise SevenZipError("the archive states an impossible dictionary")
    return 0xFFFFFFFF if code == 40 else (2 | code & 1) << (code // 2 + 11)


def _unpack(folder: _Folder, packed: bytes, max_bytes: int) -> bytes:
    if folder.size > max_bytes:
        raise SevenZipError("the unpacked file exceeds its byte limit")
    if folder.method == b"\x21" and len(folder.properties) == 1:
        spec = {"id": lzma.FILTER_LZMA2, "dict_size": _dictionary(folder.properties)}
    elif folder.method == b"\x03\x01\x01" and len(folder.properties) == 5 and folder.properties[0] < 225:
        code, size = struct.unpack("<BI", folder.properties)
        spec = {"id": lzma.FILTER_LZMA1, "lc": code % 9, "lp": code // 9 % 5, "pb": code // 45,
                "dict_size": max(size, 4096)}
    elif folder.method == b"\x00":
        return packed
    else:
        raise SevenZipError("this compression method is not supported")
    if spec["dict_size"] > 1 << 28:
        raise SevenZipError("the archive needs too much memory")
    try:
        data = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[spec]).decompress(packed, max_length=folder.size)
    except lzma.LZMAError as error:
        raise SevenZipError("the archive is damaged") from error
    if len(data) != folder.size:
        raise SevenZipError("the archive is damaged")
    return data


def _unpacked(raw: bytes, header: _Reader, max_bytes: int) -> tuple[list[bytes], int]:
    position, packed, folders = _streams(header)
    at, out, total = 32 + position, [], 0
    for size, folder in zip(packed, folders, strict=True):
        total += folder.size
        if total > max_bytes:
            raise SevenZipError("the unpacked files exceed their byte limit")
        data, at = _unpack(folder, raw[at:at + size], max_bytes), at + size
        start = 0
        for part, crc in zip(folder.parts, folder.crcs, strict=True):
            piece = data[start:start + part]
            if crc is not None and zlib.crc32(piece) != crc:
                raise SevenZipError("the archive is damaged")
            out.append(piece)
            start += part
    return out, total


def members(raw: bytes, *, max_bytes: int = 250_000_000) -> dict[str, bytes]:
    """The named, non-empty files of the archive."""
    if raw[:6] != SIGNATURE or len(raw) < 32:
        raise SevenZipError("the file is not a 7z archive")
    offset, size, crc = struct.unpack("<QQI", raw[12:32])
    header = raw[32 + offset:32 + offset + size]
    if len(header) != size or zlib.crc32(header) != crc:
        raise SevenZipError("the archive is damaged")
    reader = _Reader(header)
    kind = reader.byte()
    if kind == _ENCODED:
        (header,), _ = _unpacked(raw, reader, 10_000_000)
        reader = _Reader(header)
        kind = reader.byte()
    if kind != _HEADER:
        raise SevenZipError("the archive has no file list")
    reader.expect(_STREAMS)
    pieces, _ = _unpacked(raw, reader, max_bytes)
    reader.expect(_FILES)
    count, names, empty = reader.count(), [], [False] * 0
    empty = [False] * count
    while (kind := reader.byte()) != _END:
        part = _Reader(reader.take(reader.number()))
        if kind == _NAMES:
            if part.byte():
                raise SevenZipError("external file names are not supported")
            names = part.data[part.at:].decode("utf-16-le").split("\0")[:count]
        elif kind == _EMPTY_STREAM:
            empty = part.bits(count)
    filled = [name for name, nothing in zip(names, empty, strict=True) if not nothing]
    if len(filled) != len(pieces):
        raise SevenZipError("the archive's file list does not match its content")
    return dict(zip(filled, pieces, strict=True))

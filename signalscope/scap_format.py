"""SCAP v1: bounded parsing and incremental reversible obfuscation."""
import hashlib
import json
import os
import re
import struct
import tempfile
from pathlib import Path

HEADER = struct.Struct('<4sBBHIQ32s')
MAX_METADATA = 65536
MAX_PAYLOAD = 500 * 1024 * 1024
CHUNK = 1024 * 1024  # multiple of the 32-byte keystream block


class ScapError(ValueError):
    pass


def validate_metadata(m):
    if not isinstance(m, dict):
        raise ScapError('Metadati non validi')
    for key in ('capture_id', 'display_name', 'recorded_at', 'source_type', 'location_hint'):
        if not isinstance(m.get(key), str) or not 1 <= len(m[key]) <= 256:
            raise ScapError(f'Metadati non validi: {key}')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', m['capture_id']):
        raise ScapError('Identificativo non valido')
    if m.get('codec') != 'h264_mp4' or (m.get('width'), m.get('height')) not in ((640, 360), (854, 480)):
        raise ScapError('Formato video non supportato')
    for key, low, high in [('fps', 20, 30), ('duration_ms', 20000, 30000)]:
        value = m.get(key)
        if type(value) not in (int, float) or not low <= value <= high:
            raise ScapError(f'Metadati non validi: {key}')
    o = m.get('obfuscation')
    if not isinstance(o, dict) or o.get('method') != 'sha256_xor_v1' or not re.fullmatch('[0-9a-fA-F]{32}', str(o.get('seed_hex', ''))):
        raise ScapError('Offuscamento non supportato')
    return m


def xor_stream(data, seed, block_start=0):
    # Large integer XOR avoids a Python loop for every payload byte.
    keys = b''.join(hashlib.sha256(seed + i.to_bytes(8, 'little')).digest()
                    for i in range(block_start, block_start + (len(data) + 31) // 32))
    return (int.from_bytes(data, 'little') ^ int.from_bytes(keys[:len(data)], 'little')).to_bytes(len(data), 'little')


def read_header(stream):
    size = os.fstat(stream.fileno()).st_size
    raw = stream.read(HEADER.size)
    if len(raw) != HEADER.size:
        raise ScapError('File incompleto')
    magic, major, minor, flags, meta_len, payload_len, digest = HEADER.unpack(raw)
    if magic != b'SCAP':
        raise ScapError('Formato non supportato')
    if (major, minor, flags) != (1, 0, 0):
        raise ScapError('Versione non supportata')
    if not 0 < meta_len <= MAX_METADATA or not 0 < payload_len <= MAX_PAYLOAD:
        raise ScapError('Dimensione non supportata')
    if size != HEADER.size + meta_len + payload_len:
        raise ScapError('File incompleto o lunghezze incongruenti')
    try:
        metadata = validate_metadata(json.loads(stream.read(meta_len).decode('utf-8')))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ScapError(f'Metadati non validi: {exc}') from exc
    return metadata, payload_len, digest


def pack(source, metadata, output):
    source, output = Path(source), Path(output)
    if source.suffix.lower() != '.mp4' or output.suffix.lower() != '.scap':
        raise ScapError('Sono richiesti input .mp4 e output .scap')
    if not 0 < source.stat().st_size <= MAX_PAYLOAD:
        raise ScapError('Dimensione non supportata')
    m = dict(metadata)
    seed = os.urandom(16)
    m['obfuscation'] = {'method': 'sha256_xor_v1', 'seed_hex': seed.hex()}
    validate_metadata(m)
    encoded = json.dumps(m, ensure_ascii=False).encode('utf-8')
    if len(encoded) > MAX_METADATA:
        raise ScapError('Metadati troppo grandi')
    # Exclusive output prevents accidental overwrites.
    with output.open('xb') as dest:
        try:
            dest.write(HEADER.pack(b'SCAP', 1, 0, 0, len(encoded), source.stat().st_size, bytes(32)))
            dest.write(encoded)
            digest = hashlib.sha256()
            with source.open('rb') as src:
                pos = 0
                while data := src.read(CHUNK):
                    digest.update(data)
                    dest.write(xor_stream(data, seed, pos // 32))
                    pos += len(data)
            dest.seek(20)
            dest.write(digest.digest())
        except BaseException:
            dest.close()
            output.unlink(missing_ok=True)
            raise
    return m


def decode(path, directory, progress=lambda value: None, cancelled=lambda: False):
    path = Path(path)
    if path.suffix.lower() != '.scap':
        raise ScapError('Apri un file .scap')
    target = None
    try:
        with path.open('rb') as src:
            metadata, size, expected = read_header(src)
            seed = bytes.fromhex(metadata['obfuscation']['seed_hex'])
            fd, name = tempfile.mkstemp(suffix='.mp4', dir=directory)
            target = Path(name)
            digest = hashlib.sha256()
            with os.fdopen(fd, 'wb') as dest:
                pos = 0
                while pos < size:
                    if cancelled():
                        raise ScapError('Caricamento annullato')
                    data = src.read(min(CHUNK, size - pos))
                    if not data:
                        raise ScapError('File incompleto')
                    raw = xor_stream(data, seed, pos // 32)
                    digest.update(raw)
                    dest.write(raw)
                    pos += len(data)
                    progress(int(pos * 100 / size))
            if digest.digest() != expected:
                raise ScapError('Integrity check failed: integrità non verificata')
        return metadata, target
    except BaseException:
        if target:
            target.unlink(missing_ok=True)
        raise

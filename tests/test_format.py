import hashlib
import struct
import pytest
from signalscope.scap_format import HEADER, MAX_PAYLOAD, ScapError, pack, decode, xor_stream


@pytest.fixture
def capture(tmp_path):
    metadata = {'capture_id': 'TEST-001', 'display_name': 'Test capture',
                'recorded_at': '2000-01-01T00:00:00', 'source_type': 'test',
                'location_hint': 'unspecified', 'codec': 'h264_mp4',
                'width': 640, 'height': 360, 'fps': 24, 'duration_ms': 24000}
    source = tmp_path / 'source.mp4'
    source.write_bytes(bytes(range(256)) * 5000 + b'end')
    path = tmp_path / 'test.scap'
    pack(source, metadata, path)
    return source, path, metadata


def test_roundtrip(capture, tmp_path):
    source, path, _ = capture
    assert HEADER.size == 52
    assert path.read_bytes()[:8] == b'SCAP\x01\x00\x00\x00'
    metadata, target = decode(path, tmp_path)
    assert target.read_bytes() == source.read_bytes()
    assert hashlib.sha256(target.read_bytes()).digest() == path.read_bytes()[20:52]


def test_stream_matches_reference():
    data, seed = bytes(range(101)), bytes(range(16))
    expected = bytes(v ^ hashlib.sha256(seed + (i // 32).to_bytes(8, 'little')).digest()[i % 32] for i, v in enumerate(data))
    assert xor_stream(data, seed) == expected


@pytest.mark.parametrize('mutation', ['magic', 'version', 'flags', 'truncate', 'hash', 'payload', 'oversize', 'json', 'trailing'])
def test_invalid_files(capture, tmp_path, mutation):
    _, path, _ = capture
    raw = bytearray(path.read_bytes())
    if mutation == 'magic': raw[0] = 0
    elif mutation == 'version': raw[4] = 2
    elif mutation == 'flags': raw[6] = 1
    elif mutation == 'truncate': raw = raw[:-1]
    elif mutation == 'hash': raw[20] ^= 1
    elif mutation == 'payload': raw[-1] ^= 1
    elif mutation == 'oversize': struct.pack_into('<Q', raw, 12, MAX_PAYLOAD + 1)
    elif mutation == 'json': raw[52] = 255
    elif mutation == 'trailing': raw += b'junk'
    path.write_bytes(raw)
    before = set(tmp_path.iterdir())
    with pytest.raises(ScapError):
        decode(path, tmp_path)
    assert set(tmp_path.iterdir()) == before


def test_cancel_cleanup(capture, tmp_path):
    before = set(tmp_path.iterdir())
    with pytest.raises(ScapError, match='annullato'):
        decode(capture[1], tmp_path, cancelled=lambda: True)
    assert set(tmp_path.iterdir()) == before


def test_no_overwrite(capture):
    source, path, metadata = capture
    with pytest.raises(FileExistsError):
        pack(source, metadata, path)


def test_untrusted_path_is_text(capture, tmp_path):
    source, _, metadata = capture
    metadata['location_hint'] = '../../outside.mp4'
    path = tmp_path / 'paths.scap'
    pack(source, metadata, path)
    directory = tmp_path / 'private'
    directory.mkdir()
    loaded, target = decode(path, directory)
    assert target.parent == directory
    assert loaded['location_hint'] == '../../outside.mp4'

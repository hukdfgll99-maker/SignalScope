import struct
import pytest
from signalscope.scap_format import ScapError
from signalscope.video_engine import validate_mp4


def box(kind, body):
    return struct.pack('>I4s', len(body) + 8, kind) + body


def test_audio_rejected(tmp_path):
    path = tmp_path / 'audio.mp4'
    handler = box(b'hdlr', bytes(8) + b'soun' + bytes(12))
    path.write_bytes(box(b'ftyp', b'isom' + bytes(4)) + box(b'moov', box(b'trak', box(b'mdia', handler))))
    with pytest.raises(ScapError, match='Audio'):
        validate_mp4(path)


def test_invalid_length(tmp_path):
    path = tmp_path / 'invalid.mp4'
    path.write_bytes(struct.pack('>I4s', 500, b'ftyp'))
    with pytest.raises(ScapError):
        validate_mp4(path)

import cv2
import struct
from pathlib import Path
from .scap_format import ScapError


def validate_mp4(path):
    """Inspect ISO-BMFF boxes without loading media data or invoking a process."""
    with Path(path).open('rb') as stream:
        size = Path(path).stat().st_size
        def boxes(start, end, depth=0):
            pos = start
            while pos < end:
                if end - pos < 8:
                    raise ScapError('Struttura MP4 non valida')
                stream.seek(pos)
                length, kind = struct.unpack('>I4s', stream.read(8))
                header = 8
                if length == 1:
                    raw = stream.read(8)
                    if len(raw) != 8:
                        raise ScapError('MP4 incompleto')
                    length = struct.unpack('>Q', raw)[0]
                    header = 16
                elif length == 0:
                    length = end - pos
                if length < header or pos + length > end:
                    raise ScapError('Struttura MP4 non valida')
                if depth == 0 and pos == 0 and kind != b'ftyp':
                    raise ScapError('Richiesto un contenitore MP4')
                if kind in (b'moov', b'trak', b'mdia') and depth < 3:
                    boxes(pos + header, pos + length, depth + 1)
                elif kind == b'hdlr' and depth == 3:
                    stream.seek(pos + header + 8)
                    if stream.read(4) == b'soun':
                        raise ScapError('Audio non supportato: esportare il video senza audio')
                pos += length
        boxes(0, size)


class VideoReader:
    def __init__(self, path, metadata=None):
        validate_mp4(path)
        self.capture = cv2.VideoCapture(str(path))
        self.fps = self.capture.get(cv2.CAP_PROP_FPS)
        self.count = int(self.capture.get(cv2.CAP_PROP_FRAME_COUNT))
        self.width = int(self.capture.get(cv2.CAP_PROP_FRAME_WIDTH))
        self.height = int(self.capture.get(cv2.CAP_PROP_FRAME_HEIGHT))
        codec = int(self.capture.get(cv2.CAP_PROP_FOURCC)).to_bytes(4, 'little').decode('ascii', errors='replace').lower()
        if not self.capture.isOpened() or not 20 <= self.fps <= 30 or self.count <= 0 or (self.width, self.height) not in ((640, 360), (854, 480)) or codec not in ('avc1', 'h264'):
            self.close()
            raise ScapError('Codec o profilo video non supportato: richiesto MP4 H.264 MVP')
        self.duration_ms = round(self.count / self.fps * 1000)
        if not 20000 <= self.duration_ms <= 30000:
            self.close()
            raise ScapError('Durata non supportata: utilizzare 20–30 secondi')
        if metadata and (metadata['width'] != self.width or metadata['height'] != self.height or abs(metadata['fps'] - self.fps) > .1 or abs(metadata['duration_ms'] - self.duration_ms) > 100):
            self.close()
            raise ScapError('Il video non corrisponde ai metadati')
        self.next_index = 0

    def read_frame(self, index):
        index = max(0, min(int(index), self.count - 1))
        if index != self.next_index:
            self.capture.set(cv2.CAP_PROP_POS_FRAMES, index)
        ok, frame = self.capture.read()
        if not ok:
            raise ScapError('Fotogramma non leggibile')
        self.next_index = index + 1
        return frame

    def close(self):
        self.capture.release()

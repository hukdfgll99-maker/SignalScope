"""Inspect a container and verify payload integrity without opening a player."""
import argparse
import json
import tempfile
from signalscope.scap_format import decode

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('capture')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='signalscope-check-') as directory:
        metadata, _ = decode(args.capture, directory)
        print(json.dumps(metadata, indent=2, ensure_ascii=False))
        print('Integrity OK')

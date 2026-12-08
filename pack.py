"""Command-line entry point: validate an MP4 and package it as SCAP."""
import argparse
import json
from pathlib import Path
from signalscope.video_engine import VideoReader
from signalscope.scap_format import pack


def main():
    parser = argparse.ArgumentParser(description='SignalScope offline packer')
    parser.add_argument('source', type=Path)
    parser.add_argument('metadata', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    metadata = json.loads(args.metadata.read_text('utf-8'))
    video = VideoReader(args.source, metadata)
    video.close()
    pack(args.source, metadata, args.output)
    print(f'Created {args.output}')


if __name__ == '__main__':
    main()

from __future__ import annotations

import gzip
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator


def absolute_path(filename: str) -> Path:
    return Path(__file__).parent / filename


def gzip_file(filename: str) -> Iterator[BinaryIO]:
    with gzip.GzipFile(absolute_path(filename), "rb") as fh:
        yield fh


@pytest.fixture
def ext4_bin() -> Iterator[BinaryIO]:
    yield from gzip_file("data/ext4.bin.gz")


@pytest.fixture
def ext4_sparse_bin() -> Iterator[BinaryIO]:
    yield from gzip_file("data/ext4_sparse.bin.gz")


@pytest.fixture
def ext4_symlink_bin() -> Iterator[BinaryIO]:
    yield from gzip_file("data/ext4_symlink_test.bin.gz")


@pytest.fixture
def ext4_meta_bg_bin() -> Iterator[BinaryIO]:
    # A 12 MiB filesystem with 1 KiB blocks, 64 byte group descriptors and 48 groups of 16 inodes, so the descriptors
    # span three meta groups. The directory ``files`` holds ``f000`` to ``f599``, each containing ``file <n>\n``.
    # Created with:
    #   mkfs.ext4 -b 1024 -g 256 -N 768 -O meta_bg,^resize_inode,^has_journal,^metadata_csum -d <tree> <file>
    yield from gzip_file("data/ext4_meta_bg.bin.gz")

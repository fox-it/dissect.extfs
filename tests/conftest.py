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
def ext2_sparse_bin() -> Iterator[BinaryIO]:
    # An ext2 filesystem with 4 KiB blocks, so files are mapped with indirect blocks. It holds ``sparse_end`` (8 KiB of
    # ``A`` in a 64 KiB file), ``sparse_all`` (a 40 KiB hole) and ``sparse_far`` (4 KiB of ``B`` at offset 5 GiB, mapped
    # through the triple indirect block). Created with:
    #   mkfs.ext4 -t ext2 -b 4096 -N 64 -d <tree> <file>
    yield from gzip_file("data/ext2_sparse.bin.gz")

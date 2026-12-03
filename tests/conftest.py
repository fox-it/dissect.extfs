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
def ext4_xattr_ibody_bin() -> Iterator[BinaryIO]:
    # A filesystem with 512 byte inodes and no metadata checksums. ``many_xattrs`` has the in-inode extended attributes
    # ``user.key1`` to ``user.key9`` (``value_1`` to ``value_9``), which run past the first 256 bytes of the inode.
    # ``extra_isize_28`` has 28 bytes of extra inode fields instead of 32 and the in-inode ``user.name`` (``hello``).
    # Created with:
    #   mkfs.ext4 -b 1024 -I 512 -N 32 -O ^has_journal,^metadata_csum -d <tree> <file>
    #   debugfs -w <file> with:
    #     ssv min_extra_isize 28
    #     sif /extra_isize_28 extra_isize 28
    #     ea_set /many_xattrs user.key<n> value_<n>     (for n in 1 to 9)
    #     ea_set /extra_isize_28 user.name hello
    yield from gzip_file("data/ext4_xattr_ibody.bin.gz")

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
def ext4_inline_data_bin() -> Iterator[BinaryIO]:
    # A filesystem with inline data. The files ``small_40``, ``medium_100`` and ``large_150`` hold that many bytes of
    # ``ABC...``; the first two are inline, the second one continues in the system.data extended attribute.
    # ``inline_dir`` is an inline directory holding ``a``. ``xattr_dir`` is an inline directory whose entries
    # ``one`` to ``four`` fill i_block and whose entries ``five`` and ``six`` are in system.data; they are links to the
    # files in ``targets``. ``block_dir`` holds 40 files and is too large to be inline. Created with:
    #   mkfs.ext4 -b 1024 -I 256 -N 128 -O inline_data,^has_journal,^metadata_csum -d <tree> <file>
    #   debugfs -w <file> with:
    #     mkdir /xattr_dir
    #     ln /targets/<name> /xattr_dir/<name>             (for one to four)
    #     sif /targets/<name> links_count 2                (for one to six)
    #     ea_set -f <dirents> /xattr_dir system.data       (the directory entries for five and six, 24 bytes)
    #     sif /xattr_dir size 84
    yield from gzip_file("data/ext4_inline_data.bin.gz")

from __future__ import annotations

import io
import struct
from types import SimpleNamespace

import pytest

from dissect.extfs.exceptions import Error
from dissect.extfs.extfs import _parse_extents

BLOCK_SIZE = 1024


def _header(entries: int, max_: int, depth: int) -> bytes:
    return struct.pack("<HHHHI", 0xF30A, entries, max_, depth, 0)


def _index(block: int, child: int) -> bytes:
    return struct.pack("<IIHH", block, child, 0, 0)


def _extent(block: int, length: int, start: int) -> bytes:
    return struct.pack("<IHHI", block, length, 0, start)


def _inode(blocks: dict[int, bytes]) -> SimpleNamespace:
    data = bytearray(BLOCK_SIZE * 16)
    for number, block in blocks.items():
        data[number * BLOCK_SIZE : number * BLOCK_SIZE + len(block)] = block
    return SimpleNamespace(extfs=SimpleNamespace(block_size=BLOCK_SIZE, fh=io.BytesIO(bytes(data))))


def test_extent_tree() -> None:
    """Test a two-level tree: the inode's root names two leaves."""
    inode = _inode(
        {
            5: _header(1, 84, 0) + _extent(0, 4, 100),
            6: _header(1, 84, 0) + _extent(4, 4, 200),
        }
    )
    root = _header(2, 4, 1) + _index(0, 5) + _index(4, 6)
    extents = [(extent.ee_block, extent.ee_start_lo) for extent in _parse_extents(inode, io.BytesIO(root))]
    assert extents == [(0, 100), (4, 200)]


@pytest.mark.parametrize(
    ("root", "blocks", "match"),
    [
        pytest.param(
            _header(4, 4, 1) + _index(0, 5) * 4,
            {5: _header(1, 84, 0) + _extent(0, 4, 100)},
            "refers to block 5 twice",
            id="one-child-four-times",
        ),
        pytest.param(
            _header(1, 4, 1) + _index(0, 5),
            {5: _header(1, 84, 1) + _index(0, 5)},
            "has depth 1, expected 0",
            id="node-points-at-itself",
        ),
        pytest.param(_header(5, 4, 0), {}, "has 5 of 4 entries", id="more-entries-than-max"),
        pytest.param(_header(1, 9, 0), {}, "but holds at most 4", id="max-larger-than-the-node"),
        pytest.param(_header(1, 4, 6) + _index(0, 5), {}, "depth 6 exceeds 5", id="too-deep"),
    ],
)
def test_extent_tree_damaged(root: bytes, blocks: dict[int, bytes], match: str) -> None:
    """Test that a tree that loops, fans out over one block, or claims more entries than fit is an error."""
    with pytest.raises(Error, match=match):
        list(_parse_extents(_inode(blocks), io.BytesIO(root)))

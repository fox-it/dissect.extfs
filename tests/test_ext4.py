from __future__ import annotations

import datetime
import stat
from io import BytesIO
from typing import TYPE_CHECKING, BinaryIO
from unittest.mock import call, patch

from dissect.extfs.c_ext import c_ext
from dissect.extfs.extfs import EXT4, ExtFS, INode

if TYPE_CHECKING:
    from logging import Logger


def test_ext4(ext4_bin: BinaryIO) -> None:
    extfs = ExtFS(ext4_bin)

    assert extfs.type == EXT4
    assert extfs.block_count == 2048
    assert extfs.groups_count == 1
    assert extfs.groups_offset == 2048
    assert extfs._group_desc_size == 64
    assert str(extfs.uuid) == "ab98e08e-e2da-4bc9-bfc6-1ac5eafb1001"
    assert extfs.volume_name == ""
    assert extfs.last_mount == "/tmp/mnt"

    root = extfs.root
    assert root.size == 1024
    assert root.filetype == stat.S_IFDIR
    assert root.filename == "/"
    assert sorted(root.dirlist().keys()) == [".", "..", "lost+found", "test_file", "xattr_cap"]

    inode = extfs.get("test_file")
    assert inode.size == 26
    assert inode.filetype == stat.S_IFREG
    assert inode.filename == "test_file"
    assert inode.open().read() == b"dissect test file in ext4\n"

    assert inode.atime == datetime.datetime(2018, 5, 29, 8, 57, 58, tzinfo=datetime.timezone.utc)
    assert inode.atime_ns == 1527584278000000000

    assert extfs.journal
    assert len(list(extfs.journal.commits())) == 2


def test_xattr(ext4_bin: BinaryIO) -> None:
    e = ExtFS(ext4_bin)

    inode = e.get("xattr_cap")

    xattrs = inode.xattr
    assert len(xattrs) == 2
    assert xattrs[0].name == "security.selinux"
    assert xattrs[0].value == b"unconfined_u:object_r:unlabeled_t:s0\x00"
    assert xattrs[1].name == "security.capability"
    assert xattrs[1].value == b"\x01\x00\x00\x02\x00\x04@\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"


def test_sparse(ext4_sparse_bin: BinaryIO) -> None:
    extfs = ExtFS(ext4_sparse_bin)

    sparse_start = extfs.get("sparse_start")
    assert sparse_start.size == 0x3C000
    assert sparse_start.dataruns() == [(None, 160), (1833, 80)]

    sparse_hole = extfs.get("sparse_hole")
    assert sparse_hole.size == 0x3C000
    assert sparse_hole.dataruns() == [(1537, 80), (None, 80), (1697, 80)]

    sparse_end = extfs.get("sparse_end")
    assert sparse_end.size == 0x28000
    assert sparse_end.dataruns() == [(1793, 40), (None, 120)]

    sparse_all = extfs.get("sparse_all")
    assert sparse_all.size == 0x500000
    assert sparse_all.dataruns() == [(None, 5120)]


def test_symlinks(ext4_symlink_bin: BinaryIO) -> None:
    path = "/path/to/dir/with/file.ext"

    extfs = ExtFS(ext4_symlink_bin)
    assert extfs.get(path).link == "../../../../other/path/source/to/my/file.ext"


@patch("dissect.extfs.extfs.INode.open", return_value=BytesIO(b"\x00" * 16))
@patch("dissect.extfs.extfs.log", create=True, return_value=None)
@patch("dissect.extfs.extfs.ExtFS")
def test_infinite_loop_protection(ExtFS: ExtFS, log: Logger, *args) -> None:
    ExtFS.sb.s_inodes_count = 69
    ExtFS.sb.s_feature_incompat = 0
    ExtFS._dirtype = c_ext.ext2_dir_entry_2
    inode = INode(ExtFS, 1, filetype=stat.S_IFDIR)
    inode.size = 16
    for _ in inode.iterdir():
        pass
    assert call.critical("Zero-length directory entry in %s (offset 0x%x)", inode, 0) in log.mock_calls


def test_inline_data(ext4_inline_data_bin: BinaryIO) -> None:
    extfs = ExtFS(ext4_inline_data_bin)

    for name, size, inline in (("small_40", 40, True), ("medium_100", 100, True), ("large_150", 150, False)):
        inode = extfs.get(name)
        assert bool(inode.inode.i_flags & c_ext.EXT4_INLINE_DATA_FL) == inline
        assert inode.open().read() == bytes(65 + i % 26 for i in range(size))

    inline_dir = extfs.get("inline_dir")
    assert inline_dir.inode.i_flags & c_ext.EXT4_INLINE_DATA_FL
    entries = inline_dir.listdir()
    assert sorted(entries) == [".", "..", "a"]
    assert entries["."].inum == inline_dir.inum
    assert entries[".."].inum == extfs.root.inum
    assert extfs.get("inline_dir/a").open().read() == b"a\n"

    xattr_dir = extfs.get("xattr_dir")
    assert xattr_dir.inode.i_flags & c_ext.EXT4_INLINE_DATA_FL
    assert xattr_dir.size == 84
    names = ["one", "two", "three", "four", "five", "six"]
    assert [entry.filename for entry in xattr_dir.iterdir()] == [".", "..", *names]
    for name in names:
        assert extfs.get(f"xattr_dir/{name}").inum == extfs.get(f"targets/{name}").inum
        assert extfs.get(f"xattr_dir/{name}").open().read() == f"{name}\n".encode()

    assert sorted(extfs.get("block_dir").listdir())[2:] == [f"file_{i:02d}" for i in range(40)]

#!/usr/bin/env python3
"""Writes the fuzz_memh_import seeds: exported memory handle buffers built to the layout
documented above ucp_memh_exported_pack() (src/ucp/core/ucp_rkey.c). ucp_memh_pack(EXPORT)
cannot produce one in this build (no MD can export a memh), so they are built by hand.
Usage: gen_memh_import.py <out dir>"""
import os
import struct
import sys

UCP_MEMH_BUFFER_FLAG_EXPORTED = 1


def info_size(total):
    """ucp_memh_info_size_pack(): 1 byte (total-1), or 0 + 16-bit (total-3) if that is > 255."""
    packed = total - 1
    if packed > 255:
        return struct.pack("<BH", 0, packed - 2)
    return struct.pack("<B", packed)


def tl_mkey(mkey, gid):
    body = struct.pack("<B", len(mkey)) + mkey + struct.pack("<B", len(gid)) + gid
    total = 1 + len(body)
    if total - 1 > 255:
        total += 2
    return info_size(total) + body


def memh(records, flags=UCP_MEMH_BUFFER_FLAG_EXPORTED, mem_type=0, address=0x10000,
         length=4096, uuid=0x1122334455667788, reg_id=1, md_map=None):
    if md_map is None:
        md_map = (1 << len(records)) - 1
    fields = struct.pack("<HQB", flags, md_map, mem_type)
    fields += struct.pack("<QQQQ", address, length, uuid, reg_id)
    return info_size(1 + len(fields)) + fields + b"".join(records)


SEEDS = {
    "one_tl_mkey": memh([tl_mkey(bytes(range(16)), b"mlx5_0")]),
    "two_tl_mkeys": memh([tl_mkey(b"\xaa" * 8, b"mlx5_0"), tl_mkey(b"\x55" * 32, b"ib_0")]),
    "cuda_mem_type": memh([tl_mkey(b"\x01" * 24, b"mlx5_1")], mem_type=1, length=1 << 20),
    "long_mkey": memh([tl_mkey(bytes(range(255)), b"mlx5_2" + b"\x00" * 10)]),
    "not_exported": memh([tl_mkey(b"\x02" * 8, b"mlx5_0")], flags=0),
}

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
for name, data in SEEDS.items():
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)

#!/usr/bin/env python3
"""Writes the fuzz_read_profile seeds: ucx_read_profile dump files built to the layout that
ucs_profile_write() writes (src/ucs/profile/profile.c) and the packed structs in
src/ucs/profile/profile_defs.h (file version 3). The fuzz build has no --enable-profiling, so
the seeds are built by hand.
Usage: gen_read_profile.py <out dir>"""
import os
import struct
import sys

VERSION = 3
MODE_ACCUM, MODE_LOG = 1 << 0, 1 << 1
TYPE_SAMPLE, TYPE_BEGIN, TYPE_END, TYPE_REQ_NEW, TYPE_REQ_EVENT, TYPE_REQ_FREE = range(6)
HEADER_SIZE = 4 + 4 + 1024 + 1024 + 64 + 4 + 4 + 16 * 3 + 8


def cstr(s, n):
    return s.encode()[:n - 1].ljust(n, b"\0")


def location(file, func, name, line, typ):
    # ucs_profile_location_t: file[64] function[64] name[32] int line, uint8 type
    return cstr(file, 64) + cstr(func, 64) + cstr(name, 32) + struct.pack("<iB", line, typ)


def thread(tid, start, end, accum, records):
    # ucs_profile_thread_header_t, then one ucs_profile_thread_location_t per location,
    # then num_records ucs_profile_record_t.
    out = struct.pack("<IQQQ", tid, start, end, len(records))
    out += b"".join(struct.pack("<QQ", t, c) for t, c in accum)
    out += b"".join(struct.pack("<QQII", ts, p64, p32, loc) for ts, p64, p32, loc in records)
    return out


def profile(mode, env, locations, threads):
    env = env.encode()
    locs = b"".join(locations)
    thr = b"".join(threads)
    env_off = HEADER_SIZE
    loc_off = env_off + len(env)
    thr_off = loc_off + len(locs)
    hdr = struct.pack("<II", VERSION, 0)
    hdr += cstr("/usr/lib/libucs.so.0", 1024) + cstr("./app -n 4", 1024) + cstr("node01", 64)
    hdr += struct.pack("<II", 4242, mode)
    hdr += struct.pack("<QQ", env_off, len(env))
    hdr += struct.pack("<QQ", loc_off, len(locs))
    hdr += struct.pack("<QQ", thr_off, len(thr))
    hdr += struct.pack("<Q", 1000000000)
    assert len(hdr) == HEADER_SIZE
    return hdr + env + locs + thr


LOCS = [
    location("ucp_worker.c", "ucp_worker_progress", "progress", 2800, TYPE_BEGIN),
    location("ucp_worker.c", "ucp_worker_progress", "", 2810, TYPE_END),
    location("tag_send.c", "ucp_tag_send_nbx", "tag_send", 220, TYPE_REQ_NEW),
    location("tag_send.c", "ucp_request_complete", "complete", 40, TYPE_REQ_EVENT),
    location("ucp_request.c", "ucp_request_free", "free", 60, TYPE_REQ_FREE),
    location("rndv.c", "ucp_rndv_progress", "sample", 900, TYPE_SAMPLE),
]
ACCUM = [(1500, 3), (0, 3), (700, 2), (300, 2), (100, 2), (50, 1)]
RECORDS = [
    (1000, 0, 0, 0), (1500, 0, 0, 1), (1600, 0xdead0000, 16, 2), (1700, 0xdead0000, 1, 3),
    (1800, 0xdead0000, 0, 4), (1900, 7, 7, 5), (2000, 0, 0, 0), (2600, 0, 0, 1),
]

SEEDS = {
    "accum_one_thread": profile(MODE_ACCUM, "UCX_TLS=tcp", LOCS, [thread(100, 0, 5000, ACCUM, [])]),
    "log_one_thread": profile(MODE_LOG, "", LOCS, [thread(100, 0, 5000, [(0, 0)] * len(LOCS), RECORDS)]),
    "both_two_threads": profile(MODE_ACCUM | MODE_LOG, "UCX_TLS=tcp UCX_PROFILE_MODE=log,accum", LOCS,
                                [thread(100, 0, 5000, ACCUM, RECORDS),
                                 thread(101, 200, 4000, ACCUM, RECORDS[2:5])]),
    "empty": profile(MODE_ACCUM | MODE_LOG, "", [], []),
}


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, data in SEEDS.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()

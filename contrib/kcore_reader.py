#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

"""Run drgn with a standalone C /proc/kcore memory reader.

Build from the repository root:
    cc -shared -fPIC -O2 -o contrib/kcore_reader.so contrib/kcore_reader.c
Run with permission to read /proc/kcore, using the modified drgn build:
    python contrib/kcore_reader.py [-s VMLINUX] [SCRIPT [ARG ...]]

Requires a native ELF64 kernel with physical addresses in /proc/kcore (Linux
4.11 or later) and /sys/kernel/vmcoreinfo. The shared library supports one open
target at a time. Its duplicated drgn_error definition is version-dependent.
"""

import argparse
import ctypes
import os
from pathlib import Path
import runpy
import struct
import sys

import drgn
from drgn.cli import run_interactive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-s", "--symbols", action="append", default=[])
    parser.add_argument(
        "--library", type=Path, default=Path(__file__).with_suffix(".so")
    )
    parser.add_argument("script", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    lib = ctypes.CDLL(str(args.library.resolve()), use_errno=True)
    lib.kcore_open.argtypes = (ctypes.c_char_p,)
    lib.kcore_open.restype = ctypes.c_int
    lib.kcore_close.argtypes = ()
    lib.kcore_close.restype = None
    lib.kcore_read.argtypes = (
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_bool,
    )
    lib.kcore_read.restype = ctypes.c_void_p

    if lib.kcore_open(b"/proc/kcore") < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), "/proc/kcore")
    try:
        prog = drgn.Program(drgn.host_platform)
        prog.add_memory_segment(0, (1 << 64) - 1, lib.kcore_read, physical=True)
        address, size = (
            int(value, 16)
            for value in Path("/sys/kernel/vmcoreinfo").read_text().split()
        )
        note = prog.read(address, size, physical=True)
        if len(note) < 24:
            raise ValueError("truncated VMCOREINFO note")
        namesz, descsz, _ = struct.unpack_from("=III", note)
        if namesz != 11 or note[12:23] != b"VMCOREINFO\0" or descsz > len(note) - 24:
            raise ValueError("invalid VMCOREINFO note")
        prog.set_linux_kernel_custom(note[24 : 24 + descsz], is_live=True)
        try:
            prog.load_debug_info(args.symbols, default=True, main=True)
        except drgn.MissingDebugInfoError as e:
            print(f"warning: {e}", file=sys.stderr)

        if args.script:
            drgn.set_default_prog(prog)
            sys.argv = args.script
            sys.path.insert(0, str(Path(args.script[0]).resolve().parent))
            runpy.run_path(
                args.script[0], init_globals={"prog": prog}, run_name="__main__"
            )
        else:
            run_interactive(prog)
    finally:
        lib.kcore_close()


if __name__ == "__main__":
    main()

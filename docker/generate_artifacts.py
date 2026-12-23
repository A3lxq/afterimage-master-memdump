#!/usr/bin/env python3
"""
Generates memdump.core -- a real ELF (ET_CORE) memory-image snapshot
of a live helper process (memholder, compiled from memholder.c) for
afterimage-master-memdump.

This is genuine process-memory acquisition, not a simulation: the
helper process is actually run, actually holds this deployment's
secrets in its own global/static data, heap allocations, two
different stack frames, and process environment, and
core_writer.acquire_and_build() reads its real resident memory
straight out of /proc/<pid>/maps + /proc/<pid>/mem while it's paused
-- the same primitive tools like gcore/LiME ultimately rely on. See
core_writer.py's module docstring for why this approach is used
instead of the kernel's own core-dump mechanism.

Ten flags, matching ten different places a secret can genuinely end
up in a process's memory:
  1  global/static data segment, buffer A
  2  global/static data segment, buffer B
  3  heap allocation (never freed), buffer A
  4  heap allocation (never freed), buffer B
  5  heap allocation (never freed), buffer C
  6  stack-local buffer in the DEEPEST call frame
  7  process environment variable (LK_SESSION_TOKEN) -- never touched
     by the helper's own code, present purely because it inherited it
     at exec time
  8  stack-local buffer in a SHALLOWER call frame
  9  heap allocation, single-byte XOR'd under one key -- brute force
     all 256 keys to recover it
 10  heap allocation, single-byte XOR'd under a DIFFERENT key (there
     is a third XOR'd heap blob too -- a decoy that does not decode to
     anything matching the flag format under any key)

Flags 9/10/the decoy are deliberately sent to the helper over stdin,
never argv/envp, so no plaintext copy of them ever lands in the
process's stack/argv/env area -- see memholder.c's header comment.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))
from generate_flags import flag_for  # noqa: E402
import core_writer  # noqa: E402

HELPER_PATH = "/opt/app/memholder"


def main(out_dir: str) -> None:
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)

    flags = {n: flag_for(secret, n) for n in range(1, 11)}
    decoy_plain = "fallback-cache-disabled"[:15].ljust(15, "x")

    ready_r, ready_w = os.pipe()
    sync_r, sync_w = os.pipe()

    env = dict(os.environ)
    env["LK_SESSION_TOKEN"] = flags[7]

    argv = [
        HELPER_PATH,
        flags[1], flags[2], flags[3], flags[4], flags[5],
        flags[6], flags[8],
        str(ready_w), str(sync_r),
    ]

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        env=env,
        pass_fds=(ready_w, sync_r),
    )
    os.close(ready_w)
    os.close(sync_r)

    stdin_payload = (
        flags[9] + "\n" + flags[10] + "\n" + decoy_plain + "\n"
    ).encode("ascii")
    proc.stdin.write(stdin_payload)
    proc.stdin.flush()

    try:
        core_bytes = core_writer.acquire_and_build(proc.pid, ready_r, sync_w)
    finally:
        os.close(ready_r)
        os.close(sync_w)
        proc.stdin.close()
        rc = proc.wait(timeout=10)
        if rc != 0:
            print(f"[!] memholder exited with code {rc}", file=sys.stderr)

    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "memdump.core")
    with open(out_path, "wb") as fh:
        fh.write(core_bytes)
    print(f"Wrote {out_path} ({len(core_bytes)} bytes)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: generate_artifacts.py <output_dir>", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1])

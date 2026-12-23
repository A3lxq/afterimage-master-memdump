# Afterimage -- Live Memory

![banner](banner.jpeg)

**Difficulty: Master tier.** The sixth of eight tiers in
**Afterimage**, a digital-forensics-and-incident-response game --
following Latchkey Forensics' consultants through one case file per
tier. Each box hands you artifacts to analyse, never a service to
break into.

**This box is forensics only -- there is no live target.** Download
`memdump.core`, a real ELF (`ET_CORE`) memory snapshot of a genuinely
running helper process, and recover everything it was holding in RAM.

> See [`STORY.md`](STORY.md) for the case file.

## The flag chain

All 10 flags are genuinely recoverable from the one shipped artifact
-- no decoys are shaped like the flag format, so anything matching
`HLC{xxxxxxxxxx}` is real and counts. Eight sit in plain text,
scattered across different real memory regions (global/static data,
heap allocations, two different stack frames, and the process's own
environment block); the last two are heap allocations, each
single-byte XOR-obfuscated under its own key (there's a third XOR'd
heap blob too -- a decoy that does not decode to anything flag-shaped
under any key).

1-2. **Global/static data** -- two buffers in the process's own data segment.
3-5. **Heap allocations** -- three buffers, never freed.
6. **Stack, deepest frame** -- a local buffer three function calls deep.
7. **Process environment** -- a variable the process never even touches itself, just inherited at launch.
8. **Stack, a shallower frame** -- a local buffer one call shallower than #6.
9-10. **Two XOR'd heap blobs**, each under a different single-byte key -- brute force all 256 possibilities per blob.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source, which
the orchestrator pulls in as a git submodule under its own
`boxes-src/afterimage-master-memdump/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/afterimage-master-memdump:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/afterimage-master-memdump:latest
```

Then download and analyse it -- `file`/`readelf -l` both recognise it
as a real core file, and any ELF-aware tool can walk its program
headers:
```bash
curl -O http://<host>:5000/artifacts/memdump.core
file memdump.core
readelf -l memdump.core
strings memdump.core | grep HLC
```

## A note on how this file was built

`memdump.core` is NOT produced by triggering the kernel's own
core-dump mechanism (`ulimit -c` / `core_pattern`) -- that path isn't
portable across every host this box might deploy to (some intercept
it via `apport`/`systemd-coredump`). Instead, `docker/core_writer.py`
acquires a *real* snapshot directly: a tiny helper process
(`docker/memholder.c`) genuinely holds this deployment's secrets in
its own memory while paused, and the acquisition code reads its
actual resident memory straight out of `/proc/<pid>/maps` +
`/proc/<pid>/mem` -- the same primitive tools like `gcore`/LiME rely
on -- then packages it into a minimal, structurally valid ELF
(`ET_CORE`) file. Every build of this box is parsed independently (a
from-scratch, stdlib-only ELF program-header reader, plus `file` and
`readelf`) to confirm the file is genuinely valid before it's ever
shipped.

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- There is no live target in this box. Nothing here needs to be scanned,
  logged into, or attacked -- analyse `memdump.core`.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details

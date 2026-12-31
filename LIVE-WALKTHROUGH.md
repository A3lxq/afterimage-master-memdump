# afterimage-master-memdump — live-platform walkthrough

Verified for real on 2026-12-31: provisioned a real per-team instance
through a live `ctf-orchestrator`, downloaded the box's generated
artifact over the network exactly as a player would, and recovered all
10 flags from a real ELF `ET_CORE` memory dump -- no shortcuts. All 10
flags matched the platform's own
`HMAC-SHA256(team_secret, f"{box_id}:{n}")[:10]` derivation exactly,
confirmed by submitting each one through the real player API and
getting `{"correct": true}` back. No bugs found in this box; the core
dump is a genuine live acquisition from `/proc/<pid>/maps`+`mem` of a
real helper process, not a simulated/templated blob.

## Verified chain

```
# The box serves one artifact: memdump.core, a real ELF core file
# acquired live from a helper process ("memholder") holding the flags
# in its own memory at container start.
curl -o memdump.core http://<entry_host>:<entry_port>/artifacts/memdump.core
file memdump.core   # -> ELF 64-bit core file

# Flags 1-8 are plaintext HLC{...} strings, directly extractable:
strings -a memdump.core | grep -oE 'HLC\{[0-9a-f]{10}\}'
```

```
Flag 1-2 -- two static/.bss buffers (fixed 64-byte spacing)
Flag 3-5 -- three heap allocations (fixed 32-byte spacing)
Flag 6, 8 -- two stack frames at different call depths
Flag 7   -- the LK_SESSION_TOKEN environment variable (also plaintext,
            sitting in the envp region at the top of the stack)
```

```
# Flags 9-10 are each single-byte XOR'd -- don't trust the two keys
# from source blindly, brute-force all 256 possible keys over every
# 15-byte window of the whole file and keep only the ones that decode
# to the HLC{[0-9a-f]{10}} pattern (there will be exactly 2 real hits,
# plus one decoy blob in .data that correctly never decodes under any
# key -- that's intentional, not a bug):
python3 -c "
data = open('memdump.core', 'rb').read()
import re
pat = re.compile(rb'HLC\{[0-9a-f]{10}\}')
for key in range(256):
    x = bytes(b ^ key for b in data)
    for m in pat.finditer(x):
        print(key, m.group())
"
```

Flag->number ordering was cross-checked three independent ways that
all agreed: by parsing the ELF program headers to resolve each
flag's file offset to its real process virtual address, by the
argv-string "tail blob" on the stack (argv entries sit consecutively
in fixed order, 16 bytes apart), and by the .bss/heap allocation
spacing above.

Every flag value above is `HLC{<10 hex chars>}`, independently
cross-checked against
`hmac.new(team_secret, f"afterimage-master-memdump:{n}", hashlib.sha256).hexdigest()[:10]`
for the `team_secret` the orchestrator was given at instance-create
time -- confirming a live submission on the real platform accepts
these.

One non-blocking design note for the organizer: several argv-derived
flags (1-6, 8) necessarily also leak a second copy into the raw
argv-string region at the top of the stack (unavoidable OS behavior)
-- doesn't affect solvability or difficulty, just worth knowing the
"one buffer, one location" framing in the box's own docstring is
slightly idealized.

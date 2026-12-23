# Case File 6: Live Memory

The request this time is unusual, even for Latchkey: the client wants
the analyst to look at a process that's still *running*. Not a disk.
Not a log. The thing itself, mid-thought, before anyone gets a chance
to call it in for the night and let it tidy up after itself.

That's the whole point. A process that's been told to shut down
cleanly gets the chance to zero its own buffers, free its own
allocations, scrub whatever it was holding before the memory is
handed back to the kernel for someone else to reuse. A process that's
simply paused -- mid-breath -- doesn't get that chance. Whatever it was
holding is still exactly where it put it: a couple of fields it keeps
close by in its own static storage, a handful of buffers out on the
heap it never bothered to free, a value or two tucked into the stack
frames of whatever function it happened to be three calls deep into,
and -- because somebody, somewhere, set an environment variable they
should not have -- a credential sitting in plain sight in its own
environment block.

Most of that reads like an open book the moment you capture it. Two
small blocks on the heap don't, though -- not garbage, just
*wrong*, the same way the static blob in the last case was wrong,
except this time there's no hint anywhere about which key was used.
There's no hint needed. There are only 256 of them.

# Notes and writeup (Ctrl+K → `notes`)

- **Your notes:** markdown, saved per binary in your browser.
- **The timeline** records itself, per binary:
  - crashes, with their cyclic offset;
  - script runs (to the end, or where they stopped and why);
  - payload-check warnings;
  - seccomp filters;
  - remote runs;
  - save points.
- **Writeup ▸** builds markdown from:
  - the binary and its protections, the libc, and a seccomp summary;
  - your notes and the timeline;
  - the solver, exported as a pwntools script.
- **Save** writes `writeup.md` next to the binary and asks before replacing an existing one. **Copy** puts it on the clipboard.

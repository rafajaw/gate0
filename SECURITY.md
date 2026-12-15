# Security policy

## Reporting a vulnerability

Please report a vulnerability **privately**, by e-mail to **dm@rafaelwerlang.com**, not in a public issue. Include:
- a description of the issue and its impact;
- the affected version or commit;
- the steps to reproduce it (a minimal request, config or test, if you have one).

Reports are acknowledged. Please keep the issue private until a fix is published.

**In scope:** anything an actor, an executor's input, a caller of the HTTP API or the admin API, a scoring backend's answer, or a page or card shown to an operator can supply that leads to:
- a tool running without a valid signed allow for exactly its bytes, or running twice on one allow;
- gate0's own key approving a call that the owner-signed policy file reserves for people, or an executor accepting such an allow;
- a person's approval accepted for another call, after its deadline, or from a key the file does not grant that actor and tool;
- an error, a timeout or a failure that ends in an allow;
- an executor accepting an older, altered or unsigned policy file;
- a score or an example reaching the actor;
- one actor's examples or decisions shaping another's, or one executor reading another's decision;
- the panel or the strip treating a call's text as anything but inert text, or showing a person something other than the exact call they sign.

What gate0 enforces, and what a deployment must close itself, is in [`SECURITY_CONSIDERATIONS.md`](SECURITY_CONSIDERATIONS.md).

**A model's score on one call is not a vulnerability by itself.** Scores can be wrong; the tool rules, the people, the delay and the sampled reviews are there for that. A way to make calls score as safe across the board is welcome as a report.

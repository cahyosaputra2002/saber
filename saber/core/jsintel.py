"""Shared JS-intel primitives for the DOM sinks both collectors look for.

Two plugins read the same public bundles for the same question — is there a
message listener a foreign origin could reach? — so the rule lives here once
instead of drifting apart. It did drift: `webexplore` gained the receiver
check (Meta engagement, 16 Nov 2026) while `deepdiver` kept the broad
`addEventListener("message")` match and composed a phantom `message-forge`
chain out of a WebSocket's own plumbing on meta.ai.

The receiver decides, not the property name:

- `window`/`self`/`globalThis`/`top`/`parent`/`frames` — and a bare global
  `addEventListener("message")` — are the page's own channel, reachable from
  any origin: the sink class.
- anything else (`ws`, `n.port1`, `this.#M`, an unattributable
  `(ch = new BroadcastChannel(x)).onmessage=`) receives from its own peer and
  is not a cross-origin sink. Positive evidence only: an unidentified receiver
  is never silently promoted to "page".
"""

from __future__ import annotations

import re

PAGE_MESSAGE_RECEIVERS = frozenset(
    {"window", "self", "globalThis", "top", "parent", "frames"}
)

# `self` is BOTH the page's window and a worker's global — the same token
# means different things depending on where the code runs. A component that
# COMPOSES chains cannot afford that ambiguity (field: the only
# `self.onmessage=` in the wing bundle lived inside a worker Blob string and
# composed a phantom message-forge chain), so the sink extractor asks for this
# stricter set while the crawler keeps the wider one.
UNAMBIGUOUS_PAGE_RECEIVERS = PAGE_MESSAGE_RECEIVERS - {"self"}

# A dotted member chain ("n.port1", "this.#M"); captured so the receiver is
# available without a second pass over the body.
MEMBER_CHAIN = r"[A-Za-z_$][\w$]*(?:\s*\??\.\s*(?:[A-Za-z_$][\w$]*|#[A-Za-z_$][\w$]*))*"

# A compiled bundle can validate in another chunk, so the presence or absence
# of a LOCAL origin reference is a triage cue, never a verdict on its own.
MESSAGE_LISTENER = re.compile(
    r"(?:(?P<recv1>" + MEMBER_CHAIN + r")\s*\??\.\s*)?"
    r"addEventListener\s*\(\s*['\"]message['\"]"
    r"|(?:(?P<recv2>" + MEMBER_CHAIN + r")\s*\??)?\.\s*onmessage\s*="
)
ORIGIN_CHECK = re.compile(r"\.origin\b|\[['\"]origin['\"]\]")


def listener_receiver(match: "re.Match[str]") -> str:
    """The receiver chain for a listener match, whitespace-normalized.
    Empty string when the call is bare or the receiver cannot be identified."""
    return re.sub(r"\s+", "", match.group("recv1") or match.group("recv2") or "")


def is_page_listener(
    match: "re.Match[str]", receivers: frozenset[str] = PAGE_MESSAGE_RECEIVERS
) -> bool:
    """True only when the match is the page's own message channel.

    `receivers` lets a caller that composes chains pass the stricter
    `UNAMBIGUOUS_PAGE_RECEIVERS` (see its note on `self`)."""
    receiver = listener_receiver(match)
    if receiver:
        return receiver in receivers
    return "addEventListener" in match.group(0)

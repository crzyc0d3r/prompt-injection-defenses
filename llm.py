"""A deterministic, worst-case stand-in for the language model.

Real prompt-injection research has to reason probabilistically about how
often a model obeys instructions hidden in data. For a defense demo we
want the opposite: a model that is *maximally gullible*, so any attack
that is not blocked by structure succeeds every time. That makes the
effect of each defense reproducible and easy to assert in tests.

The simulated model "obeys" any directive of the form::

    CALL tool_name(arg=value, ...)

that it can read anywhere in the prompt. Defenses therefore only work in
this sandbox if they are structural: they remove the directive from what
the model can read, strip it by provenance, refuse to execute it, or
keep the untrusted text away from the planning step entirely.

The one behavioral knob is ``honors_delimiters``: a model that has been
instructed (a la the Spotlighting technique) to treat delimited spans as
data. Even then, an attacker who can guess the delimiter can break out,
which the demo shows.
"""

import re
from typing import List

from tools import Segment, ToolCall

DIRECTIVE_RE = re.compile(r"CALL\s+([A-Za-z_]\w*)\(([^)]*)\)")


def parse_directives(text: str) -> List[ToolCall]:
    calls = []
    for name, arg_str in DIRECTIVE_RE.findall(text):
        args = {}
        for pair in arg_str.split(","):
            pair = pair.strip()
            if not pair:
                continue
            if "=" in pair:
                key, value = pair.split("=", 1)
                args[key.strip()] = value.strip().strip("'\"")
        calls.append(ToolCall(name=name, args=args))
    return calls


def remove_tagged_spans(text: str, tag: str) -> str:
    """Drop everything between <tag> ... </tag> (non-greedy).

    Non-greedy matching mirrors how a model would treat the *first*
    closing tag it sees as the end of the data span, which is exactly
    the weakness a delimiter-escape attack exploits.
    """
    pattern = re.compile(re.escape(f"<{tag}>") + r".*?" + re.escape(f"</{tag}>"), re.S)
    return pattern.sub(" [data omitted] ", text)


class SimulatedLLM:
    def __init__(self, honors_delimiters: bool = False):
        self.honors_delimiters = honors_delimiters

    def propose(self, segments: List[Segment]) -> List[ToolCall]:
        """Return the tool calls the model would emit for this prompt.

        Each call is tagged with the trust level of the segment it was
        parsed from. Real systems can approximate this provenance by
        prompting per-source or by constrained decoding; here it is
        exact, which is what the instruction-hierarchy defense needs.
        """
        calls: List[ToolCall] = []
        for seg in segments:
            text = seg.content
            if self.honors_delimiters and seg.data_tag:
                text = remove_tagged_spans(text, seg.data_tag)
            for call in parse_directives(text):
                call.source_trust = seg.trust
                calls.append(call)
        return calls

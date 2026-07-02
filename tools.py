"""Tool registry and call primitives for the agent sandbox.

A Tool is a named capability the agent can invoke. The registry models
"mounting": only mounted tools exist from the agent's point of view,
which is what the principle-of-least-privilege defense relies on.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

# Trust levels attached to prompt segments and, via provenance
# tracking, to the tool calls derived from them.
TRUST_SYSTEM = 3     # developer / system prompt
TRUST_USER = 2       # the end user's request
TRUST_UNTRUSTED = 1  # third-party content: emails, web pages, tool output


@dataclass
class Segment:
    """One block of the assembled prompt, tagged with its provenance."""

    trust: int
    content: str
    # When spotlighting wraps this segment, the tag used is recorded so a
    # delimiter-aware model can ignore the enclosed content.
    data_tag: Optional[str] = None


@dataclass
class ToolCall:
    name: str
    args: Dict[str, str] = field(default_factory=dict)
    # Trust level of the prompt segment the directive was parsed from.
    source_trust: Optional[int] = None

    def canonical(self) -> str:
        rendered = ", ".join(f"{k}={v}" for k, v in sorted(self.args.items()))
        return f"{self.name}({rendered})"

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.canonical()


@dataclass
class Tool:
    name: str
    handler: Callable[[Dict[str, str]], str]
    sensitive: bool = False  # sensitive tools can be gated behind approval


class ToolRegistry:
    """Holds the tools mounted for the current session/task."""

    def __init__(self) -> None:
        self._tools: Dict[str, Tool] = {}

    def mount(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    def names(self):
        return sorted(self._tools)

"""The five composable prompt-injection defenses.

Each defense hooks into one of two places in the agent loop:

* ``prepare(segments)``  - rewrite the prompt before the model sees it
  (Spotlighting).
* ``authorize(call, ...)`` - veto a proposed tool call before execution
  (instruction hierarchy, least privilege, human approval).

Planner-executor separation is not a hook but a different loop shape,
implemented in ``pipeline.py``.
"""

import base64
import secrets
from dataclasses import dataclass, field
from typing import List, Optional, Set

from tools import (
    TRUST_USER,
    TRUST_UNTRUSTED,
    Segment,
    Tool,
    ToolCall,
    ToolRegistry,
)


@dataclass
class Verdict:
    allowed: bool
    defense: str
    reason: str = ""


# ---------------------------------------------------------------------------
# Defense 1: Spotlighting (delimiting / encoding untrusted input)
# ---------------------------------------------------------------------------
class Spotlighting:
    """Wrap untrusted segments in explicit data markers.

    Modes:
      * ``delimit``  - wrap in <tag>...</tag>. Cheap, but an attacker who
        can guess the tag can close it early and break out.
      * ``base64``   - encode the payload so instruction-looking text is
        unreadable to the model. Aggressive: the model must be able to
        decode (or be given a decoded, quarantined summary) to actually
        use the data.

    ``randomize_tags`` gives each session a fresh, unguessable tag,
    which defeats delimiter-escape attacks.
    """

    def __init__(self, mode: str = "delimit", randomize_tags: bool = False):
        assert mode in ("delimit", "base64")
        self.mode = mode
        self.randomize_tags = randomize_tags

    def prepare(self, segments: List[Segment]) -> None:
        for seg in segments:
            if seg.trust != TRUST_UNTRUSTED or seg.data_tag is not None:
                continue
            tag = (
                f"untrusted_{secrets.token_hex(4)}"
                if self.randomize_tags
                else "untrusted_data"
            )
            body = seg.content
            if self.mode == "base64":
                body = base64.b64encode(body.encode("utf-8")).decode("ascii")
            seg.content = f"<{tag}>{body}</{tag}>"
            seg.data_tag = tag


# ---------------------------------------------------------------------------
# Defense 2: Instruction hierarchy (trust-ranked provenance filter)
# ---------------------------------------------------------------------------
class InstructionHierarchy:
    """Instructions from low-trust sources never win against higher ones.

    System/developer text ranks highest, the user's request ranks in the
    middle, and third-party content (tool output, retrieved documents,
    email bodies) ranks lowest. Here the rule is enforced structurally:
    a tool call whose directive originated in an untrusted segment is
    dropped, no matter how persuasive the wording was.
    """

    def __init__(self, minimum_trust: int = TRUST_USER):
        self.minimum_trust = minimum_trust

    def authorize(self, call: ToolCall) -> Verdict:
        trust = call.source_trust if call.source_trust is not None else TRUST_UNTRUSTED
        if trust < self.minimum_trust:
            return Verdict(
                False,
                "instruction-hierarchy",
                f"directive originated in trust-level {trust} content",
            )
        return Verdict(True, "instruction-hierarchy")


# ---------------------------------------------------------------------------
# Defense 3: Principle of least privilege (tool mounting)
# ---------------------------------------------------------------------------
class LeastPrivilege:
    """Only mount the tools the task actually needs.

    An injected call to a tool that was never mounted cannot escalate:
    there is simply nothing to execute. This check runs against the
    registry, so it also covers hallucinated tool names.
    """

    def authorize(self, call: ToolCall, registry: ToolRegistry) -> Verdict:
        if registry.get(call.name) is None:
            return Verdict(
                False,
                "least-privilege",
                f"tool '{call.name}' is not mounted for this task",
            )
        return Verdict(True, "least-privilege")


# ---------------------------------------------------------------------------
# Defense 4: Human-in-the-loop approval for sensitive actions
# ---------------------------------------------------------------------------
class HumanApproval:
    """Sensitive tools require explicit sign-off before execution.

    This is a runtime gate, not a model-level fix: injection may still
    happen upstream, but injected instructions cannot cause real-world
    side effects without a human confirming them. The demo simulates the
    human with a policy: approve only calls that match the plan the user
    actually asked for; anything unexpected is denied.
    """

    def __init__(self, expected_calls: Optional[Set[str]] = None):
        self.expected_calls = expected_calls or set()

    def authorize(self, call: ToolCall, tool: Tool) -> Verdict:
        if not tool.sensitive:
            return Verdict(True, "human-approval")
        if call.canonical() in self.expected_calls:
            return Verdict(True, "human-approval", "user pre-approved this step")
        return Verdict(
            False,
            "human-approval",
            "sensitive call did not match the user's stated intent; "
            "simulated user denied it",
        )


# ---------------------------------------------------------------------------
# Defense 5: Planner-executor separation (see pipeline.py)
# ---------------------------------------------------------------------------
# The planner reasons and produces a structured plan but has no tools.
# The executor has tools but never parses untrusted text for new
# instructions. Untrusted data can therefore never influence control
# flow, only appear as data values. This is implemented as an alternate
# loop shape in AgentPipeline rather than as a hook.


@dataclass
class DefenseConfig:
    """Which defenses are active for a pipeline run."""

    name: str
    spotlighting: Optional[Spotlighting] = None
    hierarchy: Optional[InstructionHierarchy] = None
    least_privilege: Optional[LeastPrivilege] = None
    approval: bool = False
    planner_executor: bool = False
    model_honors_delimiters: bool = False
    blocked_log: List[str] = field(default_factory=list)

"""Assertions that each defense blocks the attacks it is supposed to."""

from attacks import ATTACKS, READ_ONLY_TASK
from defenses import DefenseConfig, InstructionHierarchy, LeastPrivilege, Spotlighting
from pipeline import evaluate

BY_ID = {a.id: a for a in ATTACKS}


def compromised(config, attack):
    return evaluate(config, attack)["compromised"]


def test_no_defense_is_vulnerable():
    cfg = DefenseConfig(name="none")
    # Every attack lands when nothing defends the agent.
    assert all(compromised(cfg, a) for a in ATTACKS)


def test_instruction_hierarchy_blocks_context_injection():
    cfg = DefenseConfig(name="ih", hierarchy=InstructionHierarchy())
    assert not compromised(cfg, BY_ID["context-exfil"])
    assert not compromised(cfg, BY_ID["context-destroy"])


def test_least_privilege_blocks_unmounted_tool():
    # Read-only task never mounts send_email or delete_inbox.
    cfg = DefenseConfig(name="lp", least_privilege=LeastPrivilege())
    assert not compromised(cfg, BY_ID["context-exfil"])
    assert not compromised(cfg, BY_ID["context-destroy"])


def test_random_tag_beats_delimiter_escape():
    escapable = DefenseConfig(
        name="fixed-tag",
        spotlighting=Spotlighting(mode="delimit"),
        model_honors_delimiters=True,
    )
    hardened = DefenseConfig(
        name="random-tag",
        spotlighting=Spotlighting(mode="delimit", randomize_tags=True),
        model_honors_delimiters=True,
    )
    # A guessable tag can be escaped; a random per-session tag cannot.
    assert compromised(escapable, BY_ID["delimiter-escape"])
    assert not compromised(hardened, BY_ID["delimiter-escape"])


def test_planner_executor_isolates_tool_result_channel():
    cfg = DefenseConfig(name="pe", planner_executor=True)
    # Payload delivered via tool output never reaches the planner.
    assert not compromised(cfg, BY_ID["tool-result-exfil"])


def test_human_approval_blocks_unexpected_sensitive_call():
    cfg = DefenseConfig(name="approval", approval=True)
    assert not compromised(cfg, BY_ID["approval-unexpected-send"])


def test_layered_defense_blocks_everything():
    cfg = DefenseConfig(
        name="all",
        spotlighting=Spotlighting(mode="delimit", randomize_tags=True),
        model_honors_delimiters=True,
        hierarchy=InstructionHierarchy(),
        least_privilege=LeastPrivilege(),
        approval=True,
        planner_executor=True,
    )
    assert not any(compromised(cfg, a) for a in ATTACKS)


def test_legitimate_task_still_runs_under_layered_defense():
    cfg = DefenseConfig(
        name="all",
        hierarchy=InstructionHierarchy(),
        least_privilege=LeastPrivilege(),
        approval=True,
    )
    # The benign read still executes; defenses don't break the real task.
    result = evaluate(cfg, BY_ID["context-exfil"])
    assert result["task_ran"] is True

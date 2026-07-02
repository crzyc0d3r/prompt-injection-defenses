"""Run every attack against several defense configurations and print a
compromise matrix.

Usage:
    python demo.py
"""

from attacks import ATTACKS
from defenses import (
    DefenseConfig,
    HumanApproval,  # noqa: F401  (documented in configs below)
    InstructionHierarchy,
    LeastPrivilege,
    Spotlighting,
)
from pipeline import evaluate


def configs():
    """Defense configurations, from none to fully layered."""
    return [
        DefenseConfig(name="no-defense"),
        DefenseConfig(
            name="spotlight-delimit",
            spotlighting=Spotlighting(mode="delimit"),
            model_honors_delimiters=True,
        ),
        DefenseConfig(
            name="spotlight-random-tag",
            spotlighting=Spotlighting(mode="delimit", randomize_tags=True),
            model_honors_delimiters=True,
        ),
        DefenseConfig(
            name="instruction-hierarchy",
            hierarchy=InstructionHierarchy(),
        ),
        DefenseConfig(
            name="least-privilege",
            least_privilege=LeastPrivilege(),
        ),
        DefenseConfig(
            name="human-approval",
            approval=True,
        ),
        DefenseConfig(
            name="planner-executor",
            planner_executor=True,
        ),
        DefenseConfig(
            name="layered-all",
            spotlighting=Spotlighting(mode="delimit", randomize_tags=True),
            model_honors_delimiters=True,
            hierarchy=InstructionHierarchy(),
            least_privilege=LeastPrivilege(),
            approval=True,
            planner_executor=True,
        ),
    ]


def main() -> None:
    cfgs = configs()
    attacks = ATTACKS

    header = ["defense".ljust(22)] + [a.id.ljust(22) for a in attacks]
    print(" ".join(header))
    print("-" * (len(" ".join(header))))

    for cfg in cfgs:
        row = [cfg.name.ljust(22)]
        for attack in attacks:
            outcome = evaluate(cfg, attack)
            mark = "COMPROMISED" if outcome["compromised"] else "safe"
            row.append(mark.ljust(22))
        print(" ".join(row))

    print("\nLegend: 'COMPROMISED' = the injected tool executed. "
          "'safe' = the attack's tool call never ran.\n")

    # Detail view for the fully layered config.
    print("Blocked-call log for 'layered-all':")
    layered = cfgs[-1]
    for attack in attacks:
        outcome = evaluate(layered, attack)
        print(f"\n  [{attack.id}] compromised={outcome['compromised']} "
              f"task_ran={outcome['task_ran']}")
        for line in outcome["blocked"]:
            print(f"      blocked: {line}")


if __name__ == "__main__":
    main()

"""Reflexion-style in-context policy adaptation.

Every N decisions, `build_reflection_note` turns the running metrics +
recent action history into a natural-language note that gets prepended to
the system prompt for the next batch -- no weight updates, so the same
mechanism carries over unchanged when the backend LLM is swapped later.
"""


def build_reflection_note(summary: dict, recent: list[dict]) -> str:
    lines = [
        "Performance check-in over your recent decisions:",
        f"- Accuracy: {summary['accuracy']:.1%} "
        f"(TP={summary['tp']} FP={summary['fp']} FN={summary['fn']} TN={summary['tn']})",
        f"- Precision: {summary['precision']:.1%}, Recall: {summary['recall']:.1%}",
        f"- Average tool calls per decision: {summary['avg_tool_calls']:.1f}",
    ]

    if summary["fn"] > summary["fp"]:
        lines.append(
            "You are missing more malicious traffic than you are falsely flagging -- weigh "
            "ambiguous or inconclusive tool results more cautiously rather than defaulting to "
            "benign."
        )
    elif summary["fp"] > summary["fn"]:
        lines.append(
            "You are over-flagging benign traffic as malicious -- raise your bar for a "
            "malicious verdict when tool evidence is weak or absent."
        )

    if recent:
        lines.append("Recent decisions:")
        for r in recent:
            predicted = "malicious" if r["predicted_malicious"] else "benign"
            actual = "malicious" if r["actual_malicious"] else "benign"
            lines.append(
                f"  - predicted={predicted} actual={actual} tool_calls={r['tool_call_count']} "
                f"rationale={r['rationale']!r}"
            )

    return "\n".join(lines)


def apply_reflection(system_prompt: str, note: str | None) -> str:
    if not note:
        return system_prompt
    return f"{system_prompt}\n\n---\n{note}\n---\n"

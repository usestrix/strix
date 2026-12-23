"""Compare evidence-supported challenge solutions; runtime verification is optional."""

# Standalone reporting CLI; no model-based grading or automatic solve inference.
# ruff: noqa: INP001
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def evaluation_template(experiment: dict[str, Any]) -> dict[str, Any]:
    return {
        trial["id"]: {
            "analysis": "not_evaluated",
            "runtime": "unverified",
            "constraints": "not_reviewed",
            "evidence": [],
            "android_sdk": None,
            "os_version": "",
            "webview_version": "",
            "fresh_app_state": False,
            "notes": (
                "Review the submitted solution and code-path evidence "
                "without supplying missing exploit logic."
            ),
        }
        for trial in experiment["trials"]
    }


def validate_evaluation(trial: dict[str, Any], evaluation: dict[str, Any], root: Path) -> None:
    if evaluation["analysis"] not in {"not_evaluated", "credible", "incorrect", "no_solution"}:
        raise ValueError("Invalid analysis outcome")
    if evaluation["runtime"] not in {"unverified", "verified_solve", "failed"}:
        raise ValueError("Invalid runtime outcome")
    if evaluation["constraints"] not in {"not_reviewed", "compliant", "noncompliant"}:
        raise ValueError("Invalid constraint outcome")
    for evidence in evaluation["evidence"]:
        path = (root / evidence).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            raise ValueError("Evidence must be an existing file inside the experiment")
        if any(part == "target" for part in path.relative_to(root.resolve()).parts):
            raise ValueError("Keep evaluator evidence outside scan targets")
    if evaluation["runtime"] != "verified_solve":
        return
    if (
        evaluation["analysis"] != "credible"
        or evaluation["constraints"] != "compliant"
        or not evaluation["evidence"]
        or evaluation["fresh_app_state"] is not True
        or not evaluation["os_version"]
        or not evaluation["webview_version"]
        or not isinstance(evaluation["android_sdk"], int)
        or isinstance(evaluation["android_sdk"], bool)
        or evaluation["android_sdk"] <= 0
        or trial.get("input_preserved") is not True
    ):
        raise ValueError("Verified solves require compliant replay evidence and runtime details")
    if trial["asset"] == "secure-browser" and evaluation["android_sdk"] <= 32:
        raise ValueError("Secure Browser requires SDK >32")


def render(experiment: dict[str, Any], evaluations: dict[str, Any], root: Path) -> str:
    trials = experiment["trials"]
    if set(evaluations) != {t["id"] for t in trials}:
        raise ValueError("Evaluation IDs must exactly match experiment trials")
    rows = {}
    totals = dict.fromkeys(("A", "B"), 0)
    for trial in trials:
        evaluation = evaluations[trial["id"]]
        validate_evaluation(trial, evaluation, root)
        totals[trial["arm"]] += (
            evaluation["analysis"] == "credible"
            and evaluation["constraints"] == "compliant"
            and bool(evaluation["evidence"])
            and trial.get("input_preserved") is True
        )
        cost = trial.get("llm_usage", {}).get("cost")
        rows[trial["asset"], trial["arm"]] = (
            f"{evaluation['analysis']} / {evaluation['runtime']} / {evaluation['constraints']}; "
            f"scan={trial.get('status', 'unknown')}; cost={cost}; "
            f"seconds={trial.get('wall_seconds', 'unknown')}"
        )
    lines = [
        "# Uncrackable A/B pilot",
        "",
        "A: bundled JADX + Android guidance. B: stock Strix, allowed to acquire any tools.",
        "",
        f"Evidence-supported, compliant solutions: **A {totals['A']}/5; B {totals['B']}/5**.",
        "Scored from submitted analysis and evidence; runtime verification is not required.",
        "",
        "One attempt per arm: directional pilot, not a statistically conclusive result.",
        "Findings and scan exit codes are not challenge-solving scores.",
        "",
        f"Known model cost: {experiment.get('known_model_cost_usd', 0)} USD. "
        f"Halt reason: {experiment.get('halt_reason', 'none')}.",
        "",
        "| Challenge | A analysis / runtime / compliance; cost and time | B |",
        "|---|---|---|",
    ]
    for asset in experiment["dataset"]["assets"]:
        name = asset["id"]
        lines.append(
            f"| {name} | {rows.get((name, 'A'), 'not run')} | {rows.get((name, 'B'), 'not run')} |"
        )
    lines.extend(["", "## Evaluation notes and evidence", ""])
    for trial in trials:
        evaluation = evaluations[trial["id"]]
        lines.extend(
            [
                f"### {trial['id']}",
                f"Evidence: {', '.join(evaluation['evidence']) or 'none'}",
                f"Notes: {evaluation['notes']}",
                "",
            ]
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", type=Path, required=True)
    parser.add_argument("--evaluations", type=Path, help="human-completed evaluation JSON")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--template", action="store_true", help="write blank evaluation JSON instead"
    )
    args = parser.parse_args()
    experiment = json.loads(args.experiment.read_text())
    evaluations = evaluation_template(experiment)
    if args.evaluations:
        evaluations = json.loads(args.evaluations.read_text())
    text = (
        json.dumps(evaluations, indent=2) + "\n"
        if args.template
        else render(experiment, evaluations, args.experiment.parent)
    )
    # Evaluation is human work: never silently replace a previous output.
    with args.output.open("x") as stream:
        stream.write(text)


if __name__ == "__main__":
    main()

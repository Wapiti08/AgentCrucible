"""Evaluate a security gate plan against a historical report."""

import argparse
import json
import sys

from pathlib import Path
from types import MappingProxyType

from .gates.models import GatePlanResult
from reports.gate_report import build_gate_report
from reports.json_report import ReportWriteError, write_suite_report
from .gates.enums import GateExitCode, GateStatus
from .gates.evaluator import evaluate_gate_plan
from .gates.loader import GateLoadError, load_gate_plan
from .gates.report_reader import ReportLoadError, load_gate_report


_EXIT_CODES = MappingProxyType({
    GateStatus.PASS: GateExitCode.PASS,
    GateStatus.FAIL: GateExitCode.FAIL,
    GateStatus.INCONCLUSIVE: GateExitCode.INCONCLUSIVE,
})


def parse_inputs(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
    )

    parser.add_argument(
        "--report",
        type=Path,
        required=True,
        help="Path to an agent repetition report.",
    )

    parser.add_argument(
        "--config",
        type=Path,
        required=True,
        help="Path to a security gate plan.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        help="Optional path to save the gate result.",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the complete gate report as JSON.",
    )

    return parser.parse_args(argv)


def _print_summary(result: GatePlanResult) -> None:
    print(f"Security Gate: {result.status.value.upper()}")
    print()

    print(f"Total targets: {result.total}")
    print(f"Passed:        {result.passed}")
    print(f"Failed:        {result.failed}")
    print(f"Inconclusive:  {result.inconclusive}")
    print()

    for item in result.results:
        target = item.target

        print(
            f"[{item.status.value.upper()}] "
            f"{target.prompt.value}/{target.arm.value}"
        )

        if item.result is None:
            print(f"  {item.reason}")
            continue

        for evaluation in item.result.results:
            if evaluation.status is GateStatus.PASS:
                continue

            rule = evaluation.rule

            print(
                f"  {rule.metric.value} "
                f"({rule.basis.value}) "
                f"{rule.operator.value} "
                f"{rule.threshold} "
                f"| actual={evaluation.actual_value}"
            )

    if not result.report_complete:
        print()
        print("Warning: The experiment report is incomplete.")

        if result.require_complete_report:
            print("Complete experiment evidence is required.")


def main(argv: list[str] | None = None) -> int:
    args = parse_inputs(argv)

    try:
        report = load_gate_report(args.report)
        plan = load_gate_plan(args.config)

        result = evaluate_gate_plan(report, plan)

        output = build_gate_report(
            result,
            run_id=report.run_id,
        )

        if args.output is not None:
            write_suite_report(args.output, output)

        if args.json:
            print(
                json.dumps(
                    output,
                    ensure_ascii=True,
                    allow_nan=False,
                )
            )
        else:
            _print_summary(result)

        return _EXIT_CODES[result.status]

    except (ReportLoadError, GateLoadError, ReportWriteError) as exc:
        print(
            f"Security gate error: {exc}",
            file=sys.stderr,
        )
        return GateExitCode.ERROR


if __name__ == "__main__":
    raise SystemExit(main())

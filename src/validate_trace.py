"""Validate a recorded execution trace without running the LLM.

Usage: python src/validate_trace.py traces/<trace>.jsonl [--replay]

--replay runs every successful tool call again with its recorded arguments and checks
that the result is identical. It needs the data files, but not the LLM.
Exit code 0 if every check passes, 1 otherwise. The report is saved beside the trace, unless one is already
there: that one is kept unless --overwrite is given.
"""
import argparse
import sys
from pathlib import Path

from agent.trace import read_trace
from agent.validate import validate
from config import ROOT
from investigate import print_validation, save_validation, toolbox


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--overwrite", action="store_true", help="replace an existing report beside the trace")
    args = parser.parse_args()
    events = read_trace(args.trace)
    replay = toolbox(events[0]["environment"]["cases"]).functions() if args.replay and events else None
    report = validate(events, replay=replay)
    print(f"{args.trace}  ({report['investigation_id']}, case {report['case_id']})")
    print_validation(report)
    # An existing report records the result from when the trace was made, possibly with older code; keep it.
    if args.trace.with_suffix(".validation.json").exists() and not args.overwrite:
        print("\nAn earlier report exists beside the trace and was kept (use --overwrite to replace it).")
    else:
        print(f"\nReport: {save_validation(args.trace, report).resolve().relative_to(ROOT)}")
    sys.exit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()

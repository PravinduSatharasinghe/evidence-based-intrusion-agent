"""Write the final assessment and the incident report for a recorded investigation, from its trace alone.

Usage: python src/incident_report.py traces/<trace>.jsonl [--replay]

The trace is validated first (with --replay, every tool call is also run again) and the result goes into both
files. Writes <trace>.assessment.json and <trace>.report.md beside the trace. No LLM is needed.
"""
import argparse
from pathlib import Path

from agent.trace import read_trace
from agent.validate import validate
from config import ROOT
from investigate import save_incident, toolbox


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--replay", action="store_true")
    args = parser.parse_args()
    events = read_trace(args.trace)
    replay = toolbox(events[0]["environment"]["cases"]).functions() if args.replay else None
    validation = validate(events, replay=replay)
    for path in save_incident(args.trace, events, validation):
        print(path.resolve().relative_to(ROOT))
    if not validation["passed"]:
        print("The trace FAILED validation; the files say so.")


if __name__ == "__main__":
    main()

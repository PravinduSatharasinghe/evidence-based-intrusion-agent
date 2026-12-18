"""Run the four tools by hand on one case. No agent is involved.

Usage: python src/try_tools.py FLOW-00003 "tcp connection attempt with no reply"
"""
import json
import sys

from agent.schemas import TOOL_SPECS
from agent.tools import Toolbox


def main(case_id, query):
    functions = Toolbox().functions()
    for name, spec in TOOL_SPECS.items():
        arguments = {"query": query} if name == "retrieve_knowledge" else {"case_id": case_id}
        result = functions[name](**spec.input_model(**arguments).model_dump())
        print(f"\n=== {name} {json.dumps(arguments)}")
        for key, value in spec.output_model.model_validate(result).model_dump().items():
            if isinstance(value, list) and isinstance(value[0], dict):
                print(f"{key}:")
                for item in value:
                    print("  -", " | ".join(f"{k}: {v}" for k, v in item.items()))
            else:
                print(f"{key}: {value}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(*(sys.argv[1:] + ["FLOW-00003", "tcp connection attempt with no reply"][len(sys.argv) - 1:]))

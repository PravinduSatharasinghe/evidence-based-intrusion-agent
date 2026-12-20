# Evidence-based network intrusion investigation agent

Code exercise on NetsLab-5GORAN-IDD. **Start here:**

- **[Main report (PDF)](reports/part6/REPORT.pdf)**
- [Demonstration video](https://drive.google.com/file/d/1uYNcPn6lqhfgWojcdlTXCxXKgLSQTvKe/view?usp=sharing) (1:23) and its [recording guide](reports/part5/VIDEO_GUIDE.md)
- Sample incident: [report](reports/part6/sample_incident/FLOW-08232_INV-f66f3451deb5.report.md), [assessment](reports/part6/sample_incident/FLOW-08232_INV-f66f3451deb5.assessment.json), [execution trace](reports/part6/sample_incident/FLOW-08232_INV-f66f3451deb5.jsonl), [validation](reports/part6/sample_incident/FLOW-08232_INV-f66f3451deb5.validation.json)

Detailed report of each part:

- [Data preparation and detector training](reports/step1/STEP1_REPORT.md)
- [Detector evaluation](reports/part1_2/PART1_2_REPORT.md)
- [Agent harness configuration](reports/part2_1/PART2_1_REPORT.md)
- [Agent tools](reports/part2_2/PART2_2_REPORT.md)
- [Model and knowledge configuration](reports/part2_3/PART2_3_REPORT.md)
- [Evidence of tool execution](reports/part3_1/PART3_1_REPORT.md)
- [Grounded justification](reports/part3_2/PART3_2_REPORT.md)
- [Final assessment and incident report](reports/part3_3/PART3_3_REPORT.md)
- [Evaluation: quality and efficiency](reports/part4/PART4_REPORT.md)

## Setup (Windows, Python 3.12)

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Download version 4 of the summary file (227 MB, CC BY 4.0):

```powershell
curl.exe -L -o data\raw\Network_Dataset.csv "https://www.kaggle.com/api/v1/datasets/download/netslabdemo/netslab-5g-oran-idd/Network_Dataset.csv?datasetVersionNumber=4"
```

## Run Part 1

| Command | Output |
|---|---|
| `.venv\Scripts\python.exe src\ingest.py` | Parquet copy and dataset record |
| `.venv\Scripts\python.exe src\prepare.py` | Audit, population, split, benign reference flows |
| `.venv\Scripts\python.exe src\train.py` | Model comparison, ablation, `models/detector.joblib` |
| `.venv\Scripts\python.exe src\review_step1.py` | Leakage and robustness checks |
| `.venv\Scripts\python.exe src\compare_finalists.py` | Logistic regression against LightGBM |
| `.venv\Scripts\python.exe src\compare_class_sets.py` | Training with and without Probe |
| `.venv\Scripts\python.exe src\evaluate.py` | Test-set metrics, confusion matrix and the agent's case files |

`data/processed/*_private.parquet` hold the labels. The agent must never read them;
it may read only `data/agent/`.

The detector learns Benign, DoS, Brute force and Web. Probe cases are in `features_unseen.parquet` as an
attack it never learns.

## Agent tools and tests

The knowledge collection is included. To rebuild it, and to try the four tools on one case:

```powershell
.venv\Scripts\python.exe src\build_knowledge.py
.venv\Scripts\python.exe src\try_tools.py FLOW-00003 "tcp connection attempt with no reply"
```

Test the harness and the tools. No LLM or raw dataset is needed:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Local LLM

The agent uses Granite 4.2 3B (Apache 2.0) through llama.cpp b13267 (MIT), on the CPU only. Exact revisions and
hashes are in `configs/models.json`. Download the runtime and the three candidate models (about 4 GB) to
`%USERPROFILE%\netlab-models`, or to the folder in `NETLAB_MODELS`:

```powershell
.venv\Scripts\python.exe src\fetch_models.py
```

Compare the models on the 7 validation selection cases (about an hour; it resumes if interrupted):

```powershell
.venv\Scripts\python.exe src\compare_llms.py selection
```

## Run an investigation

Each run writes an execution trace to `traces/` as it happens, validates it and runs its tool calls again.
It ends by printing the grounded justification (Part 3.2): the agent's explanation, with values, benign
references, contributions and sources copied from the tool results. Any number the agent wrote that no result
contains is listed for review. `--cases validation` uses validation flows; the default is the held-out cases.

Beside each trace it writes the validation report (`.validation.json`), the final assessment
(`.assessment.json`) and a readable incident report (`.report.md`) (Part 3.3).

```powershell
.venv\Scripts\python.exe src\investigate.py FLOW-09206 --cases validation
.venv\Scripts\python.exe src\investigate.py --rerun traces\FLOW-09206_INV-960ec13a712c.jsonl
.venv\Scripts\python.exe src\validate_trace.py traces\FLOW-09206_INV-960ec13a712c.jsonl --replay
.venv\Scripts\python.exe src\incident_report.py traces\FLOW-09206_INV-960ec13a712c.jsonl --replay
```

`validate_trace.py` keeps an existing validation report beside the trace unless `--overwrite` is given.
`incident_report.py` rebuilds the assessment and report from the trace alone.

## Evaluate (Part 4)

The 24 held-out cases are fixed in `reports/part4/eval_cases.json`, with their labels kept apart in
`eval_cases_private.csv`. Each batch measures time, tokens, memory and energy per investigation, and resumes if it
is stopped. A batch takes about 2 hours on a 4-core laptop. Results and method are in
`reports/part4/PART4_REPORT.md`.

```powershell
.venv\Scripts\python.exe src\run_eval.py baseline --run 1
.venv\Scripts\python.exe src\run_eval.py lean --run 1
.venv\Scripts\python.exe src\run_eval.py baseline --fail-tool explain_prediction --cases-subset diagnostic
.venv\Scripts\python.exe src\score_eval.py baseline_run1 lean_run1
.venv\Scripts\python.exe src\compare_configs.py
.venv\Scripts\python.exe src\analyse_tool_failure.py
.venv\Scripts\python.exe src\score_audit.py
```

`compare_configs.py` needs both runs of each configuration. `score_audit.py` reads the judgements a person
enters in `reports/part4/audit/audit_judgements.csv`, which is generated by `make_audit_sheet.py`.

## Demonstration (Part 5)

One live investigation of a held-out flow, shown in five steps: environment, case selection, tool calls with
their evidence, final assessment, then validation and resource use. `--pause` waits for Enter before each step.
The recording guide is `reports/part5/VIDEO_GUIDE.md`.

The [video](https://drive.google.com/file/d/1uYNcPn6lqhfgWojcdlTXCxXKgLSQTvKe/view?usp=sharing) shows run
`INV-f66f3451deb5`. Its waiting time is cut or sped up; the investigation really took 571.7 s (about 9.5 minutes).
The full trace, assessment, incident report and validation are in `traces/demo/FLOW-08232_INV-f66f3451deb5.*`.

```powershell
.venv\Scripts\python.exe src\demo.py FLOW-08232 --pause
```

## Report (Part 6)

`extra_checks.py` computes three checks made after the evaluation (order of tool calls, the abstention rule without
the LLM, impossible packet sizes). `build_report.py` draws Figure 2 and prints `report.html` to `REPORT.pdf` with
Microsoft Edge. The sample incident is a copy of the run in the video. Rerun it, or check its trace without the LLM:

```powershell
.venv\Scripts\python.exe reports\part6\extra_checks.py
.venv\Scripts\python.exe reports\part6\build_report.py
.venv\Scripts\python.exe src\investigate.py --rerun reports\part6\sample_incident\FLOW-08232_INV-f66f3451deb5.jsonl
.venv\Scripts\python.exe src\validate_trace.py reports\part6\sample_incident\FLOW-08232_INV-f66f3451deb5.jsonl --replay
```

## Dataset citation

Civciss, A., Ravihansa, V., Abed Zadeh, F., Sandeepa, C. & Liyanage, M. (2025). *Silent Signals, Loud
Threats: Using dApps for Radio Signal Intelligence-based Intrusion Detection in 5G O-RAN.* IEEE GLOBECOM.

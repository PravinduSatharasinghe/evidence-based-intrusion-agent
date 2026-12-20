# Part 5: Recording the demonstration video

The video shows one live investigation of held-out flow FLOW-08232, run by `src/demo.py`, in at most 5 minutes,
with on-screen captions and no voice.

**Final video:** https://drive.google.com/file/d/1uYNcPn6lqhfgWojcdlTXCxXKgLSQTvKe/view?usp=sharing (1:23). It is
shorter than the plan in section 5: instead of a label on each sped-up part, one caption at the start of the
investigation says that waiting time is cut or sped up and that the real run took about 9.5 minutes.

## 1. What the brief asks, and where it appears

| Brief (Part 5) | Demo step | On screen |
|---|---|---|
| Open model identifier and local execution environment | 1/5 | Granite 4.2 3B, Q4_K_M, Apache 2.0; weights SHA-256 checked; llama.cpp on 127.0.0.1; i5-10210U, CPU only |
| Selection of a held-out event and an investigation request | 2/5 | the 24 held-out IDs, FLOW-08232 marked; "label fields: none"; the request line |
| Actual execution of the tools, with call IDs and returned evidence | 3/5 | every `LLM-…` and `CALL-…` line, with evidence IDs E1–E4 and the full result under each |
| Detector prediction, local explanation, traffic observations, passages | 3/5 | E2 class scores; E3 SHAP contributions; E1 values against the benign reference; E4 passage text and source |
| Final assessment: citations, justification, uncertainty, response | 4/5 | decision, findings [E1–E4], RFC 4732 citations, uncertainty, alternatives, limitations, response tier |
| Execution validation and baseline vs improved resource use | 5/5 | 13 of 13 checks; this run's time and energy; the Part 4 baseline vs lean table |

## 2. What the run looks like

At temperature 0 the run repeats exactly. A test run on 18 December gave the same output as Part 4 baseline run 1:
- 4 tool calls and 5 LLM calls;
- attack / dos, severity medium, certainty high;
- validation passed, 13 of 13 checks.

The full output of that test is in `traces/demo/FLOW-08232_INV-7c2d3abec020.*`; read it beforehand to know what is
coming.

Raw timing, about 8 minutes in all:

| Part | Time |
|---|---|
| Step 1: model load (36 s) and SHA-256 check (about 10 s) | about 50 s |
| Step 3: LLM steps before the four tool calls | 53 s, 35 s, 22 s and 25 s |
| Step 3: the final assessment being written (740 tokens) | about 240 s |
| Tool calls, and steps 2, 4 and 5 | under 1 s each; you control the pace with Enter |

## 3. Before recording

1. Plug the laptop into mains power. Close other programs, including the Claude app. The energy reading covers
   the whole processor, so anything else running is counted.
2. Open **Windows Terminal**, maximise it, and set the font so that at least 110 characters fit on a line
   (Settings → Defaults → Appearance → font size about 12–14).
3. Go to the project folder and clear the screen:

```powershell
cd <the project folder, where README.md is>
```

```powershell
cls
```

## 4. Recording (Snipping Tool, already installed)

1. Press **Win + Shift + R**, drag over the terminal window, and click **Start**.
2. Type and run:

```powershell
.venv\Scripts\python.exe src\demo.py FLOW-08232 --pause
```

3. At each `[Enter] step n/5` prompt, wait 2–3 seconds and press Enter. The pauses give clean cut points.
4. During step 3, do nothing; the investigation runs by itself for about 6 minutes.
5. Steps 4 and 5 are longer than one screen: scroll down slowly with the mouse wheel, pausing on each section.
6. Click **Stop**. The recording is saved in `Videos\Screen Recordings`.

If anything goes wrong, just run it again: each run is a new investigation with a new ID, and the result is the
same.

## 5. Editing to 5 minutes

You need an editor that can cut, change speed and add text. Clipchamp (free, from Microsoft) does all three, but
it is **not installed** on this laptop.

**Rules that keep the video honest:**
- Never cut a tool call or its evidence.
- Every sped-up part carries the caption "▶▶ ×8 sped up" (or ×16).
- Keep the real numbers on screen. Don't edit text or numbers in the terminal.

| Video time | Clip | Speed | Caption |
|---|---|---|---|
| 0:00–0:10 | Title card (text on black) | – | Evidence-based intrusion investigation agent. Live demo: open model, local CPU, no cloud. |
| 0:10–0:20 | Step 1: model loading and SHA-256 check | ×5 | Starting the local LLM server (llama.cpp) and checking the model file. ▶▶ ×5 |
| 0:20–0:45 | Step 1: environment shown | 1× | Open model: IBM Granite 4.2 3B, 4-bit, Apache 2.0. Runs on this laptop's CPU only. |
| 0:45–1:05 | Step 2 | 1× | 24 held-out cases; labels hidden from the agent. Request: investigate FLOW-08232. |
| 1:05–1:12 | Step 3: first LLM step | ×8 | The agent chooses its first tool. ▶▶ ×8 |
| 1:12–1:32 | CALL … inspect_traffic, E1 | 1× | Tool 1, traffic: 5 values unusual against the benign reference (training data). |
| 1:32–1:37 | Second LLM step | ×8 | ▶▶ ×8 |
| 1:37–1:49 | CALL … run_detector, E2 | 1× | Tool 2, detector: DoS, score 0.9995. Call ID and evidence ID E2 recorded. |
| 1:49–1:53 | Third LLM step | ×8 | ▶▶ ×8 |
| 1:53–2:08 | CALL … explain_prediction, E3 | 1× | Tool 3, SHAP: which features pushed the detector towards DoS (logit scale). |
| 2:08–2:12 | Fourth LLM step | ×8 | ▶▶ ×8 |
| 2:12–2:27 | CALL … retrieve_knowledge, E4 | 1× | Tool 4, knowledge search: RFC 4732 passages on DoS, with IDs and sources. |
| 2:27–2:42 | Final LLM step (240 s) | ×16 | The agent writes its assessment: 740 tokens on a 4-core CPU. ▶▶ ×16 |
| 2:42–2:47 | "Finished" line | 1× | 4 tool calls, 5 LLM calls, in the real time printed on the "Finished" line (571.7 s, about 9.5 minutes, in the recorded run; 372.8 s in the quieter test run). |
| 2:47–3:45 | Step 4, scrolled | 1× | Decision: attack / DoS. Each finding cites its evidence ID; the passages are cited by ID and source. Then: classifier score ≠ assessment certainty. Alternatives and limitations stated. Response: contain, in proportion. |
| 3:45–4:10 | Step 5: validation | 1× | Validation from the trace alone: 13/13 checks, including a replay of every tool call. |
| 4:10–4:40 | Step 5: resources | 1× | Energy measured with RAPL counters. Lean configuration: −20% time and energy, same quality scores. |
| 4:40–4:55 | End card (text) | – | Code, traces and reports: [repository link]. Limits: 3B model, CPU; see report. |

Use one caption per row and keep it on screen for the whole row. The step 4 caption is in three parts; change it
as you scroll.

Export at 1080p as MP4, and check the length is under 5:00. Put the link in the report in Part 6.

## 6. Rerunning without recording

```powershell
.venv\Scripts\python.exe src\demo.py FLOW-08232
```

Traces, assessments, incident reports and validations from demo runs go to `traces/demo/`.

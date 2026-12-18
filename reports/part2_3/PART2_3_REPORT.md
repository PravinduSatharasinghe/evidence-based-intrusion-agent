# Part 2.3: Model and knowledge configuration

Status: the agent runs end to end on this laptop with a local open model. **Granite 4.2 3B** is selected. Three
candidates were compared on validation cases only. The test set is untouched for Part 4.

## 1. Selected configuration

| Item | Value |
|---|---|
| Agent LLM | IBM Granite 4.2 3B, Apache 2.0, Q4_K_M GGUF (2.09 GB) |
| Runtime | llama.cpp `llama-server` b13267 (MIT), on 127.0.0.1 only |
| Device | CPU only, 4 threads |
| Generation | Temperature 0, seed 42, thinking off, context 8,192 tokens, one request at a time, prompt cache on |
| Reply format | JSON, constrained by a grammar built from the Pydantic schemas (section 5) |
| Knowledge | 85 passages from 15 sources; BM25 keyword search, 1–3 passages per query ([Part 2.2](../part2_2/PART2_2_REPORT.md)) |
| Detector and SHAP | Part 1 logistic regression; exact linear SHAP; no extra model |
| Embeddings | None. BM25 needs no embedding model, which saves memory and energy |
| Proprietary models | None. No proprietary model is used as agent, baseline, judge or backend |

Everything is in `configs/models.json`. The agent reads `selected` from it.

## 2. Candidate models

All three are open-weight models with a documented licence. They were chosen because they are small enough for this
laptop, support tool calling, and run in llama.cpp.

| | Qwen3.5-0.8B | Qwen3.5-2B | Granite 4.2 3B |
|---|---|---|---|
| Developer | Alibaba Qwen | Alibaba Qwen | IBM |
| Licence | Apache 2.0 | Apache 2.0 | Apache 2.0 |
| Original weights | [Qwen/Qwen3.5-0.8B](https://huggingface.co/Qwen/Qwen3.5-0.8B) @ `2fc0636` | [Qwen/Qwen3.5-2B](https://huggingface.co/Qwen/Qwen3.5-2B) @ `15852e8` | [ibm-granite/granite-4.2-3b](https://huggingface.co/ibm-granite/granite-4.2-3b) @ `4e9c275` |
| GGUF used | `unsloth/Qwen3.5-0.8B-GGUF` @ `6ab4614` | `unsloth/Qwen3.5-2B-GGUF` @ `f6d5376` | `ibm-granite/granite-4.2-3b-GGUF` @ `c40945d` |
| Parameters | 0.87 B | 2.27 B | 3.66 B |
| Quantisation | Q4_K_M (4-bit), 0.50 GB | Q4_K_M, 1.19 GB | Q4_K_M, 2.09 GB |
| Tool calling (BFCL v4, model card) | 25.3 | 43.6 (thinking mode) | 52.4 |

Full revisions and SHA-256 hashes are in `configs/models.json`. `src/fetch_models.py` downloads exactly those
revisions and refuses a file whose hash differs. The weights live outside the project in
`%USERPROFILE%\netlab-models`, or in the folder named by `NETLAB_MODELS`.

Liquid LFM models were excluded because their licence is a custom one.

## 3. Hardware and device choice

| Item | Value |
|---|---|
| Laptop | Windows 11 Home, Intel Core i5-10210U (4 cores, 8 threads), 7.8 GB RAM |
| GPUs | NVIDIA GeForce MX130 (2 GB), Intel UHD Graphics |
| Free memory during runs | Often only about 1 GB, because a browser and other apps were open |

`llama-bench` speed in tokens per second (512-token prompt / 32-token reply):

| Model | CPU only | MX130 | Intel UHD |
|---|---|---|---|
| Qwen3.5-0.8B | 154.6 / 24.6 | 114.8 / 33.4 | |
| Qwen3.5-2B | 70.9 / 9.2 | 44.5 / 18.1 | 29.7 / 7.0 |
| Granite 4.2 3B | 32.3 / 7.1 | 19.1 / 9.8 (28 layers on GPU) | |

**CPU only was chosen.**
- An investigation spends most of its time reading the prompt, and the CPU reads faster than the MX130.
- Granite does not fit fully in the MX130's 2 GB of memory.
- All models then use the same hardware, so the comparison is fair.
- Energy has one source to measure in Part 4. The MX130 cannot report its power draw.

## 4. Runtime and generation settings

`src/agent/llm.py` starts `llama-server` on a free port of 127.0.0.1, uses it through the OpenAI-style
`/v1/chat/completions` endpoint and stops it afterwards. Its log goes to `logs/`.

| Setting | Value | Reason |
|---|---|---|
| Temperature | 0 | Same input, same output. The models were made to be sampled, but repeatable runs matter more here |
| Seed | 42 | Repeatability |
| Thinking | Off (`enable_thinking: false`) | Hidden reasoning tokens would add time and energy to every reply. The `reason` field gives a short, visible reason instead |
| Context | 8,192 tokens | The longest call used 4,210 tokens |
| Parallel requests | 1 | One investigation at a time |
| Prompt cache | On | Messages are only ever appended, so only about 20% of each prompt is new |
| Chat template | The model's own (`--jinja`) | |

A rerun of the same case gives the same decision. The Qwen3.5-0.8B was restarted and rerun to check this.

## 5. Prompts and the reply grammar

**System prompt.** The exact text is in [`system_prompt.txt`](system_prompt.txt) and is generated from
`src/agent/prompts.py`. It is identical for every case. It covers:
- the objective;
- the four tools;
- how to work: all four tools are required, there is a reason for each step, and the agent finishes once every
  tool has a result;
- how to judge: the detector can be wrong; contributions describe the detector, not the cause; and a doubt
  without contradicting evidence means `insufficient_evidence`;
- the final assessment format.

**Messages during the case.** Each tool result is labelled with its evidence ID, for example `RESULT E2 from
run_detector: {...}`. Notes about weak or conflicting evidence (Part 2.1) follow the result. The message then
states how many tool calls are left and which required tools are still missing.

**Reply grammar.** Every reply is JSON constrained by a grammar built from the schemas. The harness offers only the
replies it would accept at that step:

| Rule in the grammar | Why it was added |
|---|---|
| Finish is offered only when every required tool has a result, or the budget is nearly spent | Models tried to finish after two tools |
| A focus that has been inspected, or the detector once it has run, is not offered again | Models repeated calls |
| The first explanation covers the predicted class | A model explained `benign` and then misread the result |
| An open conflict allows only `insufficient_evidence` | As required by the Part 2.1 rule |
| Each decision has its own assessment type: benign has no class and severity none; low certainty means `insufficient_evidence` | Models produced "benign, severity low" and "benign, certainty low" |
| Only evidence IDs and passage IDs returned in this case can be cited | Models cited a passage as "E2". One model looped inside a free-text ID until its reply ran out |
| Findings and justification come straight before the decision | The 0.8B model wrote "web attack" in its text and then decided benign |
| Length limits: the longest valid assessment fits in one reply (1,600 tokens), even at 2 characters per token | Granite's long assessments were cut off |

The harness still checks every reply against its own rules, so the grammar only saves wasted calls. Independent
checks of the final record are part of Part 3.

## 6. Knowledge collection and retrieval

The collection and its sources are described in [Part 2.2](../part2_2/PART2_2_REPORT.md):
- 85 passages from 15 sources (MITRE ATT&CK, OWASP, IETF RFCs and the Zeek documentation), retrieved on 14 December
  2026, with licences and hashes recorded in `data/knowledge/sources.json`.
- Retrieval is BM25 keyword search: deterministic, with no second model.
- The agent writes the query, limited to 100 characters, and asks for 1–3 passages.

## 7. Model comparison

**Method.**
- Cases come from the validation split. Each detector class has one clear case (the detector is right and nothing
  is flagged) and one difficult case (the detector is wrong, or else the evidence is flagged as weak or
  conflicting). Bruteforce has no difficult case, so each set has 7 cases.
- A **development** set (seed 42) was used to find faults. A separate **selection** set (seed 7) was then used to
  choose the model.
- Right means benign for a benign flow, or attack with the correct class. Undecided means `insufficient_evidence`.

Results are saved per case in `reports/part2_3/*.jsonl`. Each record holds the full conversation, every LLM call's
tokens and time, and the server's peak memory.

| Run | Model | Right | Undecided | Wrong | Completed | Rejected replies | Median s | Max s | Mean tokens | Peak GB |
|---|---|---|---|---|---|---|---|---|---|---|
| development-v1 | Qwen3.5-0.8B | 3 | 3 | 1 | 7/7 | 0 | 83 | 107 | 9,871 | 2.28 |
| development-v1 | Qwen3.5-2B | 3 | 1 | 3 | 7/7 | 0 | 154 | 187 | 10,105 | 2.72 |
| development-v1 | Granite 4.2 3B | 3 | 3 | 1 | 7/7 | 0 | 265 | 350 | 8,093 | 3.55 |
| selection-v1 | Qwen3.5-0.8B | 3 | 3 | 1 | 7/7 | 0 | 54 | 65 | 7,902 | 2.69 |
| selection-v1 | Qwen3.5-2B | 1 | 1 | 5 | 7/7 | 0 | 102 | 153 | 9,881 | 3.52 |
| selection-v1 | Granite 4.2 3B | 2 | 5 | 0 | 4/7 | 6 | 249 | 901 | 10,592 | 3.87 |
| selection-v2 | Qwen3.5-0.8B | 1 | 4 | 2 | 7/7 | 0 | 45 | 54 | 8,265 | 2.60 |
| selection-v2 | Qwen3.5-2B | 0 | 6 | 1 | 7/7 | 0 | 149 | 359 | 12,164 | 2.48 |
| selection-v2 | Granite 4.2 3B | 1 | 6 | 0 | 2/7 | 5 | 901 | 901 | 9,607 | 3.72 |
| **selection-v3** | Qwen3.5-0.8B | 2 | 4 | 1 | 7/7 | 0 | 52 | 83 | 8,653 | 1.97 |
| **selection-v3** | Qwen3.5-2B | 1 | 5 | 1 | 7/7 | 0 | 134 | 236 | 10,302 | 2.32 |
| **selection-v3** | **Granite 4.2 3B** | **4** | **3** | **0** | **7/7** | **0** | 264 | 279 | 9,120 | 3.68 |

The detector alone is right on 5 of the 7 development cases and 6 of the 7 selection cases.

**What changed between runs.** Each change came from reading the transcripts. Every model was rerun after each
change.
- **v1 to v2:**
  - Shorter assessment fields, and replies of up to 1,600 tokens instead of 1,000.
  - Findings were written before the decision.
  - New prompt rule: do not overrule the detector without a contradicting tool result. The Qwen3.5-2B had called
    clear attacks benign because "SSH is a legitimate service".
- **v2 to v3:**
  - Only IDs returned in the case can be cited. Granite had looped inside a passage ID, which caused 5 of its 7
    incomplete cases.
  - The decision moved to straight after the justification.

**Granite in selection-v3:**
- It was right on all four clear cases, one per class.
- It abstained on all three difficult cases. On FLOW-08974 the detector is wrong (benign flow, called DoS), so
  abstaining avoided a false alarm. On FLOW-09471 and FLOW-08018 the detector is right, so abstaining lost a correct
  answer.

**Both Qwen models** called the clear DoS case FLOW-09206 benign with high certainty in v2 and v3. In the 0.8B's
case, its own findings described a DoS attack. A missed attack with high certainty is the most costly error here.

## 8. Choice and confirmed limits

**Granite 4.2 3B is selected.**

Benefits:
- It is the only candidate with no wrong decision in the final run.
- It made no wrong decision in selection-v1 either.
- It completed every case with all four tools and no rejected reply.
- Every evidence ID and passage it cited was returned in the case.

Costs:
- It is the slowest candidate, at about 4.5 minutes per case against 1 minute for the 0.8B.
- It uses the most memory, 3.7 GB.

Decisions come first and speed second. The two Qwen models stay in the configuration, so they can be rerun.

Limits confirmed from the measured runs (selection-v3, all models):

| Limit | Value | Highest seen | Decision |
|---|---|---|---|
| Tool calls | 8 | 7 | Kept |
| LLM calls | 14 | 8 | Kept |
| Tokens per case | 40,000 | 18,487 | Kept. Eight tool steps at about 4,000 tokens each would need it |
| Tokens per reply | 1,600 | 590 | Kept. It is set by the longest valid assessment, not by typical use |
| Duration | 900 s | 279 s (Granite) | Kept. Timing varied with free memory |
| Context | 8,192 tokens | 4,210 | Kept |

## 9. Fine-tuning

Not done. It would not be justified here:
- There are no labelled investigation traces to train on. Making them from the labels would risk teaching the
  agent the dataset rather than the investigation.
- The faults found were fixed by the grammar and the prompt. The remaining errors are judgement errors, and 14
  validation cases are far too few to train or test a fix for them.
- This laptop cannot fine-tune a 3B model in reasonable time; the MX130 has 2 GB of memory.

## 10. Reproduce

```powershell
.venv\Scripts\python.exe src\fetch_models.py
.venv\Scripts\python.exe src\compare_llms.py selection
.venv\Scripts\python.exe src\compare_llms.py selection granite-4.2-3b
```

- The first command downloads the runtime and the three models, about 4 GB, and checks their hashes.
- The second runs all three models on the 7 selection cases, about an hour in total. The third runs one model only.
- A run writes `reports/part2_3/selection_<model>.jsonl` and resumes if it is interrupted. The files of earlier
  runs carry a version label in their names.

## 11. Review

| Check | Result |
|---|---|
| Unit tests (harness and tools, scripted LLM) | 44 pass, including grammar offers, citation limits, field order and reply length |
| Model and runtime files | SHA-256 matches `configs/models.json` |
| Licences | Apache 2.0 for all three models and MIT for llama.cpp, checked on the model cards and the Hugging Face API |
| Local only | The server listens on 127.0.0.1. No hosted API is called |
| Repeatability | Checked once, with Qwen3.5-0.8B: same decisions after a restart |
| Granite transcripts, selection-v3 | Read in full. Decisions match the evidence. Problems are listed below |

## 12. Limitations

- Seven selection cases are too few to rank models reliably. The same cases were also used over three rounds of
  fixes, so they are no longer an unbiased test. Accuracy will be measured on held-out test cases in Part 4.
- Granite's text is mostly grounded but not always:
  - On FLOW-09471 it calls the flow "high-volume" and gives the duration as "125 ms". The tool reported a
    duration of 125 with no unit, and the volume was not unusual.
  - Some cited passages do not fit the flow, such as a DoS passage cited for a benign flow.
  - One limitation was cut off at the 200-character limit.

  The Part 4 manual audit will count these errors.
- Granite abstained on all difficult cases. This lowers coverage, which Part 4 measures.
- Energy was not measured here. Times varied with the memory that other programs were using.
- Greedy decoding (temperature 0) is outside the settings the model developers recommend. It was chosen for
  repeatability.
- The laptop slept twice during runs and interrupted them. Results are saved per case, so the runs resumed.

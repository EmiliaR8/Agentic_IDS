# Agentic Network IDS

An agentic network intrusion detection system: an LLM orchestrator reasons
over signature-based tools (Suricata + ET Open), and -- in a later stage --
a supervised classifier and a drift detector, to triage network traffic as
malicious or benign and to distinguish genuine data drift from adversarial
attempts to manipulate the models themselves.

## Approach: staged complexity

We're deliberately building this in two stages rather than all at once:

- **Stage 1 (current)**: the LLM orchestrator with signature-based tools
  only (Suricata + ET Open). This validates the actual novel part of the
  project -- tool-use orchestration, escalation reasoning, metrics/logging,
  and the Reflexion-style policy-feedback loop -- before adding the
  complexity of custom ML components. Signature tools consume raw `.pcap`
  directly, so this stage doesn't depend on the feature extractor at all
  for its operational loop (only for scoring verdicts against ground truth).
- **Stage 2 (next)**: layer in the flow-feature extractor, the supervised
  classifier, and the drift detector, once stage 1 establishes a baseline
  for LLM tool-use performance. Known limitation of stage 1 alone:
  signature-based detection has a hard ceiling (misses novel/zero-day
  patterns and adversarially-perturbed traffic by design), and it can't
  exercise the "escalate to a learned model" decision since there's nothing
  to escalate to yet -- that's specifically what stage 2 adds.

## Status

- `src/agentic_ids/tools/` -- Suricata wrapper: runs Suricata in offline
  pcap-replay mode against a ruleset and parses `eve.json` alerts into
  structured records.
- `src/agentic_ids/orchestrator/` -- stage-1 LLM orchestrator: system
  prompt, tool schema/registry, a backend-agnostic `LLMClient` interface
  (Anthropic Claude API + an OpenAI-compatible/Ollama backend for local
  Qwen/Llama), the agent loop (tool-use -> verdict), metrics tracking
  (accuracy/TP/FP/FN/TN), and the Reflexion-style in-context reflection
  step.
- `src/agentic_ids/features/` -- deterministic raw-`.pcap` ->
  flow-feature-vector extraction (CICFlowMeter-equivalent feature subset)
  and a CSV-label-join utility for CICIDS2017 ground truth. Built for
  stage 2; not on the stage-1 critical path.

Not yet implemented: the classifier, the drift detector, and the
attacker/red-agent side.

## A network-access note for anyone running this inside a sandboxed session

This repo was scaffolded inside a Claude Code remote session whose egress
policy only allowlists a small set of hosts (pypi, npm, GitHub, apt
mirrors, a few others). Both the official CICIDS2017 hosting
(`cicresearch.ca` / `205.174.165.80`, `unb.ca`) and the ET Open rule feed
(`rules.emergingthreats.net`) are **not** on that list, so neither raw
dataset downloads nor rule updates can happen from inside such a session --
`scripts/acquire_tuesday_data.sh` and `scripts/acquire_et_open_rules.sh`
must both be run somewhere with open internet access (e.g. your own
machine). Suricata itself installs fine via apt in this kind of sandbox
(`apt-get install suricata`), it's specifically the external rule feed
that's blocked.

## Stage 1: running the orchestrator

```bash
# 1. Install Suricata (works fine in a sandboxed session too)
apt-get install suricata

# 2. Fetch ET Open rules -- run this wherever you have open internet access
scripts/acquire_et_open_rules.sh config/rules

# 3. Set your LLM backend credentials, e.g. for the Claude API:
export ANTHROPIC_API_KEY=...
# ...or point --backend openai --base-url at a local Ollama endpoint
# serving qwen2.5 / llama3 for the smaller-model stage.

# 4. Build a manifest CSV (columns: pcap_path,label) -- one row per capture
#    to triage, `label` compared case-insensitively against "benign"

# 5. Run it
python scripts/run_stage1_orchestrator.py \
    --manifest data/processed/stage1_manifest.csv \
    --backend anthropic --model claude-sonnet-5 \
    --rules-path config/rules \
    --reflect-every 10 \
    --out data/processed/stage1_results.json
```

## Getting Tuesday's data (stage 2, when we get there)

```bash
# 1. Run somewhere with open internet access:
scripts/acquire_tuesday_data.sh data/raw

# 2. Build the labeled training batch (flow features from OUR extractor,
#    ground-truth labels joined from the official CSV):
python scripts/build_training_batch.py \
    --pcap data/raw/Tuesday-WorkingHours.pcap \
    --labels-csv data/raw/Tuesday-WorkingHours.pcap_ISCX.csv \
    --out data/processed/tuesday_flows.parquet
```

Tuesday's traffic is FTP-Patator / SSH-Patator brute-force attacks mixed
with benign traffic; malicious flows start well into the file (previously
observed starting around packet/sample #3,500,000), so a `--max-packets`
smoke run first is a reasonable sanity check before processing the whole
file.

## Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest tests/
```

Tests run against small synthetic pcaps generated in-memory with scapy
(`tests/conftest.py`, `tests/fixtures/`) and a `FakeLLMClient`
(`tests/fakes.py`) rather than real CICIDS2017 data or a live LLM API,
since neither is reachable/available inside this environment -- see above.
Suricata-dependent tests skip automatically if the binary isn't installed.

## Design decisions (from planning discussion)

- **Staged build order**: signature-tools-only orchestrator first (stage
  1), custom ML components (classifier + drift detector) second (stage 2)
  -- de-risks the novel agentic-orchestration part of the project before
  investing in the ML training pipeline. See "Approach" above.
- **Tool-bound-to-episode design**: each tool is bound to a specific
  capture via closure (e.g. `build_signature_scan_tool(pcap_path, ...)`)
  rather than accepting a path argument from the LLM -- one less thing the
  model can get wrong or that a crafted input could redirect.
- **Feature extraction is a shared, deterministic component** (stage 2),
  not something the LLM computes by parsing packet bytes itself. The same
  extractor will be used for offline training-batch construction and live
  inference, so train/serve features never skew.
- **Drift taxonomy** (normal / adversarial-concept / adversarial-instance,
  stage 2) follows Korycki & Krawczyk, "Adversarial Concept Drift Detection
  under Poisoning Attacks for Robust Data Stream Mining"
  ([arXiv:2009.09497](https://arxiv.org/abs/2009.09497)).
- **Reward/policy signal**: reinforcing the orchestrator's tool-use
  *strategy* (not just final-verdict correctness), via Reflexion-style
  in-context policy adaptation (periodic performance summary + action
  history fed back into the system prompt, see `orchestrator/reflection.py`)
  rather than gradient-based RL fine-tuning -- chosen specifically because
  it stays portable across the planned local-Qwen/Llama -> Claude API
  backend swap (`orchestrator/llm_client.py` abstracts both).
- **Labels**: sourced only from the official CICIDS2017 CSVs (stage 2),
  joined onto our own independently-extracted flows -- CSV *features* are
  never used.

# Agentic Network IDS

An agentic network intrusion detection system: an LLM orchestrator reasons
over signature-based tools (Snort/Suricata + ET Open), a supervised
classifier, and a drift detector to triage network traffic as malicious or
benign -- and to distinguish genuine data drift from adversarial attempts to
manipulate the models themselves.

## Status

Early scaffolding. Currently implemented:

- `src/agentic_ids/features/` -- deterministic raw-`.pcap` -> flow-feature-vector
  extraction (CICFlowMeter-equivalent feature subset), and a CSV-label-join
  utility that attaches CICIDS2017 ground-truth labels to our own
  independently-extracted flows (no CSV-derived *features* are ever used,
  only the `Label` column, matched via 5-tuple + nearest timestamp).

Not yet implemented: the classifier, the drift detector, the LLM
orchestrator + tool layer, the signature-tool integration, the RLVR-style
in-context policy adaptation loop, and the attacker/red-agent side.

## A network-access note for anyone running this inside a sandboxed session

This repo was scaffolded inside a Claude Code remote session whose egress
policy only allowlists a small set of hosts (pypi, npm, GitHub, a few
others). The official CICIDS2017 hosting (`cicresearch.ca` /
`205.174.165.80`, `unb.ca`) is **not** on that list, so raw dataset
downloads can't happen from inside such a session -- `scripts/acquire_tuesday_data.sh`
must be run somewhere with open internet access (e.g. your own machine),
and only the (much smaller) processed flow-vector output needs to make it
back into the repo/session for the rest of the pipeline to consume.

## Getting Tuesday's data (first training batch)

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

Tests run against a small synthetic pcap generated in-memory with scapy
(`tests/conftest.py`) rather than real CICIDS2017 data, since the real data
can't be fetched inside this environment either -- see above.

## Design decisions (from planning discussion)

- **Feature extraction is a shared, deterministic component**, not
  something the LLM computes by parsing packet bytes itself. The LLM
  orchestrator *calls* it as a tool; it doesn't do the vectorization via
  language generation. The same extractor is used for offline training-batch
  construction and for live inference, so train/serve features never skew.
- **Drift taxonomy** (normal / adversarial-concept / adversarial-instance)
  follows Korycki & Krawczyk, "Adversarial Concept Drift Detection under
  Poisoning Attacks for Robust Data Stream Mining"
  ([arXiv:2009.09497](https://arxiv.org/abs/2009.09497)).
- **Reward/policy signal**: reinforcing the orchestrator's tool-use
  *strategy* (not just final-verdict correctness), starting with
  Reflexion-style in-context policy adaptation (periodic performance
  summary + action history fed back into context) rather than
  gradient-based RL fine-tuning -- chosen specifically because it stays
  portable across the planned local-Qwen/Llama -> Claude API backend swap.
- **Labels**: sourced only from the official CICIDS2017 CSVs, joined onto
  our own independently-extracted flows -- CSV *features* are never used.

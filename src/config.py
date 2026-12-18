"""Shared paths and constants."""
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
MODELS = ROOT / "models"
REPORTS = ROOT / "reports" / "step1"
REPORT_12 = ROOT / "reports" / "part1_2"
AGENT_DATA = ROOT / "data" / "agent"  # cases, predictions, benign reference
KNOWLEDGE = ROOT / "data" / "knowledge"  # the agent reads only these two data folders
LLM_HOME = Path(os.environ.get("NETLAB_MODELS") or Path.home() / "netlab-models")  # outside OneDrive: 4 GB

RAW_CSV = RAW / "Network_Dataset.csv"
FLOWS = PROCESSED / "flows_raw.parquet"

DATASET = {
    "name": "NetsLab-5GORAN-IDD",
    "url": "https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd",
    "kaggle_version": 4,
    "kaggle_last_updated": "2025-08-13",
    "licence": "CC BY 4.0",
    "file": "Network_Dataset.csv",
}

SEED = 42

# Classes the detector learns, and the one it is only ever tested on.
MODEL_CLASSES = ["benign", "bruteforce", "dos", "web"]
UNSEEN_CLASS = "probe"

# Columns that encode the answer. They must never reach the detector or the agent.
LABEL_COLUMNS = ["attack_category", "attack_type", "traffic_type"]
# Attacks were defined partly by destination subnet, so the address gives the label away.
HIDDEN_FROM_AGENT = ["dst_ip"]


def load_model_config():
    return json.loads((ROOT / "configs" / "models.json").read_text(encoding="utf-8"))

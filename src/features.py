"""Feature definitions shared by training and, later, by the agent tools.

IP addresses, Zeek UIDs, row order, raw ports and every label column are
deliberately absent. `FlowPreprocessor` learns its category vocabulary from the
training partition only.
"""
import numpy as np
import pandas as pd

NUMERIC = [
    "duration", "src_bytes", "dst_bytes", "missed_bytes",
    "src_pkts", "src_ip_bytes", "dst_pkts", "dst_ip_bytes",
    "http_trans_depth", "files_total_bytes",
    "src_bytes_per_pkt", "dst_bytes_per_pkt", "total_pkts_per_s",
]
BINARY = [
    "is_GET_mthd", "http_status_error", "is_file_transfered",
    # TCP history letters: upper case = originator, lower case = responder.
    "hist_syn", "hist_synack", "hist_src_data", "hist_dst_data",
    "hist_src_fin", "hist_dst_fin", "hist_src_reset", "hist_dst_reset",
]
CATEGORICAL = ["proto", "service", "conn_state", "dst_port_group"]

HISTORY_FLAGS = {
    "hist_syn": "S", "hist_synack": "h", "hist_src_data": "D", "hist_dst_data": "d",
    "hist_src_fin": "F", "hist_dst_fin": "f", "hist_src_reset": "R", "hist_dst_reset": "r",
}

PORT_GROUPS = {
    "web": {80, 443, 8000, 8080}, "ssh": {22}, "ftp": {21}, "dns": {53}, "ntp": {123},
}


def port_group(port):
    for name, ports in PORT_GROUPS.items():
        if port in ports:
            return name
    return "other_system" if port < 1024 else "other_high"


def add_derived(df):
    """Add derived columns from raw Zeek fields. Uses no statistics from the data."""
    out = df.copy()
    out["src_bytes_per_pkt"] = out["src_bytes"] / out["src_pkts"].clip(lower=1)
    out["dst_bytes_per_pkt"] = out["dst_bytes"] / out["dst_pkts"].clip(lower=1)
    # Zeek leaves duration unset (0 here) for single-packet flows: no rate exists.
    pkts = out["src_pkts"] + out["dst_pkts"]
    out["total_pkts_per_s"] = np.where(out["duration"] > 0, pkts / out["duration"].replace(0, np.nan), 0.0)
    for name, letter in HISTORY_FLAGS.items():
        out[name] = out["history"].str.contains(letter, regex=False).astype("int8")
    out["service"] = out["service"].replace("-", "none")  # Zeek: no protocol identified
    out["service"] = out["service"].str.replace(",", "+", regex=False)  # LightGBM rejects commas in names
    out["dst_port_group"] = out["dst_port"].map(port_group)
    return out


class FlowPreprocessor:
    """log1p for heavy-tailed numerics plus one-hot categories seen in training."""

    def __init__(self, min_count=5, drop=()):
        self.min_count = min_count
        self.drop = tuple(drop)

    def fit(self, df):
        self.numeric_ = [c for c in NUMERIC if c not in self.drop]
        self.binary_ = [c for c in BINARY if c not in self.drop]
        self.vocab_ = {}
        for col in CATEGORICAL:
            if col in self.drop:
                continue
            counts = df[col].value_counts()
            self.vocab_[col] = sorted(counts[counts >= self.min_count].index)
        self.feature_names_ = (
            self.numeric_ + self.binary_
            + [f"{c}={v}" for c, values in self.vocab_.items() for v in [*values, "<other>"]]
        )
        return self

    def transform(self, df):
        parts = [np.log1p(df[self.numeric_].to_numpy("float64")), df[self.binary_].to_numpy("float64")]
        for col, values in self.vocab_.items():
            series = df[col]
            parts.extend((series == v).to_numpy("float64")[:, None] for v in values)
            parts.append((~series.isin(values)).to_numpy("float64")[:, None])
        return pd.DataFrame(np.hstack(parts).astype("float32"), columns=self.feature_names_, index=df.index)

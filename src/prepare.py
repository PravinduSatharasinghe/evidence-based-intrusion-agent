"""Audit the raw flows, select the study population and build the split.

Steps
1. Collapse rows to one per Zeek UID (undoes the HTTP x files join inflation).
2. Keep one observation point, so each connection is counted once.
3. Keep benign captures, and attack flows aimed at the lab subnet. Other flows
   recorded during attacks are kept apart as an unverified 'ambient' set.
4. Drop DDoS (not separable from DoS at flow level; see the audit).
5. Keep one representative per distinct behaviour, at most FAMILY_CAP per family,
   with a weight giving the number of flows it stands for.
6. Split by behaviour family, so near-identical flows never cross partitions.
7. Move every Probe case to its own file: an attack the detector never learns.

Usage: python src/prepare.py
"""
import json

import duckdb
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from config import FLOWS, MODEL_CLASSES, PROCESSED, REPORTS, SEED, UNSEEN_CLASS
from features import BINARY, add_derived

OBSERVATION_POINT = "172.31.0.134"
LAB_SUBNET = "192.168.0."
CLASSES = [*MODEL_CLASSES, UNSEEN_CLASS]
EXCLUDED_TYPES = ["icmp"]  # Zeek merges each ICMP flood into one flow: 2 flows here, untestable
FAMILY_CAP = 200  # most behaviours kept per class and family

CONN = {
    "src_ip": "varchar", "src_port": "int", "dst_ip": "varchar", "dst_port": "int",
    "proto": "varchar", "service": "varchar", "duration": "double", "src_bytes": "double",
    "dst_bytes": "double", "conn_state": "varchar", "missed_bytes": "double", "history": "varchar",
    "src_pkts": "double", "src_ip_bytes": "double", "dst_pkts": "double", "dst_ip_bytes": "double",
}
HTTP = {
    "http_trans_depth": "int", "files_total_bytes": "double", "is_GET_mthd": "int",
    "http_status_error": "int", "is_file_transfered": "int",
}
COUNTS = ["src_bytes", "dst_bytes", "missed_bytes", "src_pkts", "src_ip_bytes", "dst_pkts",
          "dst_ip_bytes", "http_trans_depth", "files_total_bytes"]
CATS = ["proto", "service", "conn_state", "history", "dst_port_group"]


def collapse_to_flows(con):
    """One row per UID. Connection fields are constant in a UID; HTTP fields take the maximum."""
    fields = [f"any_value({c})::{t} AS {c}" for c, t in CONN.items()]
    fields += [f"max({c}::{t}) AS {c}" for c, t in HTTP.items()]
    con.execute(
        f"""CREATE TABLE flows AS SELECT uid, min(row_id) AS row_id, count(*) AS raw_rows,
            any_value(attack_category) AS category, any_value(attack_type) AS attack_type,
            {', '.join(fields)} FROM '{FLOWS.as_posix()}' GROUP BY uid"""
    )


def audit(con):
    one = lambda q: con.execute(q).fetchone()[0]
    table = lambda q: con.execute(q).fetchdf().to_dict("records")
    raw = f"'{FLOWS.as_posix()}'"
    nulls = " + ".join(f"(count(*) - count({c}))" for c in [*CONN, *HTTP])
    return {
        "raw_rows": one(f"SELECT count(*) FROM {raw}"),
        "unique_flows": one("SELECT count(*) FROM flows"),
        "null_cells": one(f"SELECT {nulls} FROM {raw}"),
        "flows_without_identified_service": one("SELECT count(*) FROM flows WHERE service = '-'"),
        "benign_rows_from_three_repeated_uids": one(
            "SELECT sum(raw_rows)::bigint FROM flows WHERE category = 'benign' AND raw_rows = 32400"),
        "by_type": table(
            f"""SELECT category, attack_type, sum(raw_rows)::bigint AS raw_rows, count(*) AS unique_flows,
                count(*) FILTER (src_ip = '{OBSERVATION_POINT}') AS at_observation_point,
                count(*) FILTER (src_ip = '{OBSERVATION_POINT}' AND starts_with(dst_ip, '{LAB_SUBNET}')) AS aimed_at_lab
                FROM flows GROUP BY 1, 2 ORDER BY 1, 2"""),
        "captured_at_three_points": table(
            """WITH k AS (SELECT category, attack_type, dst_ip, dst_port, src_port, proto,
                   count(DISTINCT src_ip) AS ips FROM flows GROUP BY ALL)
               SELECT category, attack_type, round(avg((ips = 3)::int), 3) AS share_of_connections
               FROM k GROUP BY 1, 2 ORDER BY 1, 2"""),
    }


def behaviour_key(df):
    """Exact model inputs, with duration in e-fold bins: used to drop repeats."""
    key = df[CATS + COUNTS + BINARY].copy()
    key["duration_bin"] = np.log(df["duration"] + 1e-6).round().astype(int)
    return key.groupby(list(key.columns), sort=False).ngroup()


def family_key(df):
    """Coarser key ignoring duration, with sizes on a log2 scale: used to group the split."""
    key = df[["proto", "service", "conn_state", "dst_port_group"]].copy()
    key["flags"] = df["history"].map(lambda h: "".join(sorted(set(h) - {"T", "t"})))
    for col in ["src_bytes", "dst_bytes", "src_pkts", "dst_pkts"]:
        key[col] = np.log2(df[col] + 1).round().astype(int)
    return key.groupby(list(key.columns), sort=False).ngroup()


def split(reps):
    """60/20/20 by family, stratified on attack type."""
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    assignment = np.empty(len(reps), dtype=object)
    for fold, (_, held) in enumerate(folds.split(reps, reps["attack_type"], reps["family"])):
        assignment[held] = {0: "test", 1: "val"}.get(fold, "train")
    return assignment


def main():
    REPORTS.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    con.execute("SET memory_limit='900MB'; SET threads=4")
    collapse_to_flows(con)
    report = audit(con)

    seen = con.execute(
        f"SELECT * FROM flows WHERE src_ip = '{OBSERVATION_POINT}' ORDER BY row_id").fetchdf()
    con.close()
    seen = add_derived(seen)
    lab = seen["dst_ip"].str.startswith(LAB_SUBNET)
    benign = seen["category"] == "benign"

    ambient = seen[~benign & ~lab].drop(columns=["src_ip"]).reset_index(drop=True)
    ambient.to_parquet(PROCESSED / "ambient_unverified.parquet", index=False)

    # DoS vs DDoS: how often do the two share an identical behaviour?
    floods = seen[seen["category"].isin(["dos", "ddos"]) & lab].copy()
    floods["key"] = behaviour_key(floods)
    mix = floods.pivot_table(index="key", columns="category", values="uid", aggfunc="count", fill_value=0)
    report["dos_vs_ddos"] = {
        "dos_flows": int(mix["dos"].sum()), "ddos_flows": int(mix["ddos"].sum()),
        "dos_flows_sharing_a_ddos_behaviour": int(mix.loc[mix["ddos"] > 0, "dos"].sum()),
        "ddos_flows_sharing_a_dos_behaviour": int(mix.loc[mix["dos"] > 0, "ddos"].sum()),
    }

    keep = (benign | lab) & seen["category"].isin(CLASSES) & ~seen["attack_type"].isin(EXCLUDED_TYPES)
    pop = seen[keep].reset_index(drop=True)
    pop["behaviour"] = behaviour_key(pop)
    pop["family"] = family_key(pop)
    pop["multiplicity"] = pop.groupby(["category", "behaviour"])["uid"].transform("count")
    reps = pop.drop_duplicates(["category", "behaviour"]).reset_index(drop=True)
    distinct = reps["category"].value_counts().to_dict()
    size = reps.groupby(["category", "family"])["uid"].transform("count")
    reps = reps.sample(frac=1, random_state=SEED)
    reps = reps[reps.groupby(["category", "family"]).cumcount() < FAMILY_CAP].sort_values("row_id")
    kept = reps.groupby(["category", "family"])["uid"].transform("count")
    reps["weight"] = reps["multiplicity"] * size.loc[reps.index] / kept
    reps = reps.reset_index(drop=True)
    reps["split"] = split(reps)
    # Row order follows the class blocks of the CSV, so it must not survive in an ID.
    order = np.random.default_rng(SEED).permutation(len(reps))
    reps["case_id"] = [f"FLOW-{i:05d}" for i in order]
    reps = reps.sort_values("case_id").reset_index(drop=True)

    private = ["case_id", "uid", "row_id", "category", "attack_type", "split", "behaviour", "family",
               "multiplicity", "weight", "raw_rows"]
    reps[private].to_parquet(PROCESSED / "labels_private.parquet", index=False)
    features = reps.drop(columns=[c for c in private if c not in ("case_id", "split")] + ["src_ip", "src_port"])
    # Neutral file name: it must not tell the agent what the cases are.
    unseen = reps["category"] == UNSEEN_CLASS
    features[unseen].drop(columns="split").to_parquet(PROCESSED / "features_unseen.parquet", index=False)
    for name, part in features[~unseen].groupby("split"):
        part.drop(columns="split").to_parquet(PROCESSED / f"features_{name}.parquet", index=False)

    # Every benign flow in a training family, with repeats: the benign reference population.
    train_families = set(reps.loc[reps["split"] == "train", "family"])
    reference = pop[(pop["category"] == "benign") & pop["family"].isin(train_families)]
    reference.drop(columns=["src_ip"]).to_parquet(PROCESSED / "benign_reference_flows.parquet", index=False)

    # Development flows with every repeat, to measure what a naive random split would report.
    dev_families = set(reps.loc[reps["split"] != "test", "family"])
    pop[pop["family"].isin(dev_families) & pop["category"].isin(MODEL_CLASSES)].drop(columns=["src_ip"]).to_parquet(
        PROCESSED / "dev_flows_private.parquet", index=False)

    shared = reps.groupby("behaviour")["category"].nunique()
    report["population"] = {
        "flows": pop["category"].value_counts().to_dict(),
        "distinct_behaviours": distinct,
        "behaviours_after_family_cap": reps["category"].value_counts().to_dict(),
        "families": reps.groupby("category")["family"].nunique().to_dict(),
        "behaviours_shared_between_classes": int((shared > 1).sum()),
        "ambient_flows_set_aside": len(ambient),
        "benign_reference_flows": len(reference),
    }
    report["split"] = reps.groupby(["split", "category"]).size().unstack(fill_value=0).to_dict("index")
    report["split_by_type"] = reps.groupby(["attack_type", "split"]).size().unstack(fill_value=0).to_dict("index")
    report["split_flows_represented"] = (
        reps.groupby(["split", "category"])["weight"].sum().round().unstack(fill_value=0).to_dict("index"))
    report["largest_family_share"] = (
        reps.groupby(["category", "family"]).size().groupby("category").max()
        / reps.groupby("category").size()).round(3).to_dict()
    (REPORTS / "data_audit.json").write_text(json.dumps(report, indent=2, default=int), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k not in ("by_type", "captured_at_three_points")},
                     indent=2, default=int))


if __name__ == "__main__":
    main()

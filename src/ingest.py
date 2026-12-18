"""Convert the raw CSV to Parquet, keeping the original row order as `row_id`.

The CSV has no timestamp or capture ID, so row order is the only trace of how
the authors concatenated their captures. Everything is read as text first so
that nothing is silently coerced before the audit has looked at it.

Usage: python src/ingest.py
"""
import hashlib
import json

import duckdb

from config import DATASET, FLOWS, PROCESSED, RAW, RAW_CSV


def sha256(path, block=1 << 20):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(block):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    PROCESSED.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    con.execute("SET memory_limit='700MB'; SET threads=2; SET preserve_insertion_order=true")
    con.execute(f"SET temp_directory='{(PROCESSED / 'duckdb_tmp').as_posix()}'")
    con.execute(
        f"""
        COPY (
            SELECT (row_number() OVER ()) - 1 AS row_id, *
            FROM read_csv('{RAW_CSV.as_posix()}', header=true, all_varchar=true,
                          parallel=false, nullstr='')
        ) TO '{FLOWS.as_posix()}' (FORMAT parquet, COMPRESSION zstd)
        """
    )
    rows = con.execute(f"SELECT count(*) FROM '{FLOWS.as_posix()}'").fetchone()[0]
    columns = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM '{FLOWS.as_posix()}'").fetchall()]
    record = {**DATASET, "bytes": RAW_CSV.stat().st_size, "sha256": sha256(RAW_CSV),
              "rows": rows, "columns": columns}
    (RAW / "dataset_record.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(json.dumps(record, indent=2))


if __name__ == "__main__":
    main()

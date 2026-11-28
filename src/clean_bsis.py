import pandas as pd
from pathlib import Path
import json

SOURCE = Path("data/raw/bsis/classifier")
OUTPUT = Path("data/processed/bsis_classifier")
OUTPUT.mkdir(parents=True, exist_ok=True)

audit = {}

for file in sorted(SOURCE.glob("*.parquet")):
    df = pd.read_parquet(file)

    cleaned_rows = []
    conflict_rows = 0
    duplicate_rows_removed = 0
    language_conflicts = 0
    vector_conflicts = 0

    for text, group in df.groupby("text", sort=False):
        if group["label"].nunique() > 1:
            conflict_rows += len(group)
            continue

        row = group.iloc[0].copy()
        duplicate_rows_removed += len(group) - 1
        row["duplicate_count"] = len(group)

        if group["language"].nunique() > 1:
            row["language"] = "unknown"
            language_conflicts += 1

        if group["vector"].nunique() > 1:
            row["vector"] = "unknown"
            vector_conflicts += 1

        cleaned_rows.append(row)

    cleaned = pd.DataFrame(cleaned_rows)
    output_file = OUTPUT / file.name
    cleaned.to_parquet(output_file, index=False)

    audit[file.stem] = {
        "original_rows": len(df),
        "conflicting_label_rows_excluded": conflict_rows,
        "duplicate_rows_removed": duplicate_rows_removed,
        "language_conflict_groups": language_conflicts,
        "vector_conflict_groups": vector_conflicts,
        "clean_rows": len(cleaned)
    }

    print(f"\n{file.stem}")
    print("Original:", len(df))
    print("Conflicting rows excluded:", conflict_rows)
    print("Duplicate rows removed:", duplicate_rows_removed)
    print("Clean rows:", len(cleaned))

with open(OUTPUT / "cleaning_audit.json", "w", encoding="utf-8") as f:
    json.dump(audit, f, indent=4)

print("\nCLEANING COMPLETE")
print("Output folder:", OUTPUT)

import pandas as pd
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw" / "scamshield"
REVIEW = ROOT / "data" / "processed" / "scamshield_reviewed_120.csv"
OUT = ROOT / "data" / "processed" / "scamshield"

OUT.mkdir(parents=True, exist_ok=True)

review = pd.read_csv(REVIEW).set_index("id")

summary = {}

for split in ["train", "val", "test"]:
    df = pd.read_json(RAW / f"{split}.jsonl", lines=True)

    # Preserve original source labels explicitly
    df["source_binary_label"] = df["is_scam"]
    df["source_intent_label"] = df["head2_scam_intent"]

    # Flatten social-engineering annotations
    social = pd.json_normalize(df["head1_social_engineering"])
    social.columns = ["se_" + c for c in social.columns]
    df = pd.concat([df.reset_index(drop=True), social], axis=1)

    # Flatten extracted metadata
    metadata = pd.json_normalize(df["metadata"])
    metadata.columns = ["meta_" + c for c in metadata.columns]
    df = pd.concat([df.reset_index(drop=True), metadata], axis=1)

    # Attach independent manual review where available
    df["review_label"] = ""
    df["review_notes"] = ""
    df["review_status"] = "unreviewed"

    for idx, row in df.iterrows():
        if row["id"] in review.index:
            item = review.loc[row["id"]]
            df.at[idx, "review_label"] = item["review_label"]
            df.at[idx, "review_notes"] = item["review_notes"]
            df.at[idx, "review_status"] = "manually_reviewed"

    # Do not silently convert source labels into fraud labels
    df["source_label_warning"] = (
        "Original is_scam includes General Spam / Telemarketing"
    )

    df.drop(columns=["head1_social_engineering", "metadata"], inplace=True)

    df.to_csv(OUT / f"{split}.csv", index=False, encoding="utf-8-sig")

    summary[split] = {
        "rows": len(df),
        "reviewed": int((df["review_status"] == "manually_reviewed").sum()),
        "unreviewed": int((df["review_status"] == "unreviewed").sum()),
        "source_positive": int((df["source_binary_label"] == 1).sum()),
        "source_negative": int((df["source_binary_label"] == 0).sum())
    }

with open(OUT / "preparation_summary.json", "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

print("SCAMSHIELD PREPARATION COMPLETE")
print(json.dumps(summary, indent=2))
print("\nOutput folder:", OUT)

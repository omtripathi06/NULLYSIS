"""Build a provenance-preserving, exact/near deduplicated three-class corpus.

No source is relabelled into SUSPICIOUS or INSUFFICIENT EVIDENCE: neither has
reliable source annotations. Original source split priority is test > val > train.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import defaultdict
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/processed/nullsyis_dedicated"
LABELS = {"BENIGN", "SPAM", "FRAUD"}
SPLIT_PRIORITY = {"train": 0, "val": 1, "test": 2}


def normalized(text: str) -> str:
    text = unicodedata.normalize("NFKC", str(text)).casefold()
    return " ".join(re.findall(r"[^\W_]+", text, flags=re.UNICODE))


def record(text, label, source, original_label, language="Unknown", category="", split="train", confidence="source_label"):
    text = str(text).strip()
    if not text or label not in LABELS:
        return None
    digest = hashlib.sha256((source + "\0" + split + "\0" + text).encode("utf-8")).hexdigest()
    return {"record_id": digest, "text": text, "label": label, "source": source,
            "original_label": str(original_label), "language": str(language or "Unknown"),
            "category": str(category or ""), "original_split": split,
            "split": split, "label_confidence": confidence}


def source_rows():
    rows = []
    for split in ("train", "val", "test"):
        frame = pd.read_csv(ROOT / f"data/processed/scamshield/{split}.csv")
        for r in frame.to_dict("records"):
            raw = str(r.get("head2_scam_intent", ""))
            if raw == "Legitimate / Benign": label = "BENIGN"
            elif raw == "General Spam / Telemarketing": label = "SPAM"
            elif raw and raw not in {"nan", "None"}: label = "FRAUD"
            else: continue
            item = record(r["text"], label, "scamshield_local", raw,
                          r.get("language", "Unknown"), raw, split)
            if item: rows.append(item)
    for split in ("train", "val", "test"):
        frame = pd.read_csv(ROOT / f"data/raw/external/rasheq_scam_shield_sms/{split}.csv", encoding="utf-8")
        frame = frame[~frame.source.astype(str).str.startswith("synthetic")]
        for r in frame.to_dict("records"):
            label = {"safe": "BENIGN", "scam": "FRAUD"}.get(str(r["label"]).casefold())
            if not label: continue
            rows.append(record(r["text"], label, "rasheq_scam_shield_sms:" + str(r["source"]),
                               r["label"], "English (source-card language)", r.get("scam_type", ""),
                               split, "reported_smishing" if r["source"] == "imc2025" else "source_label"))

    # UCI has a single unlabeled-split source file; create deterministic stratified partitions.
    uci_path = ROOT / "data/raw/external/uci_sms_spam_collection/SMSSpamCollection"
    uci = pd.read_csv(uci_path, sep="\t", header=None, names=["label", "text"], encoding="utf-8")
    train_val, test = train_test_split(uci, test_size=0.15, random_state=42, stratify=uci.label)
    train, val = train_test_split(train_val, test_size=0.15 / 0.85, random_state=42, stratify=train_val.label)
    for split, frame in (("train", train), ("val", val), ("test", test)):
        for r in frame.to_dict("records"):
            label = "BENIGN" if r["label"] == "ham" else "SPAM"
            item = record(r["text"], label, "uci_sms_spam_collection", r["label"], "English", "", split)
            if item: rows.append(item)
    return rows


class UnionFind:
    def __init__(self, n): self.p = list(range(n)); self.rank = [0] * n
    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]; x = self.p[x]
        return x
    def union(self, a, b):
        a, b = self.find(a), self.find(b)
        if a == b: return
        if self.rank[a] < self.rank[b]: a, b = b, a
        self.p[b] = a
        if self.rank[a] == self.rank[b]: self.rank[a] += 1


def shingles(text):
    toks = normalized(text).split()
    if len(toks) < 3: return {" ".join(toks)} if toks else set()
    return {" ".join(toks[i:i + 3]) for i in range(len(toks) - 2)}


def simhash(tokens):
    if not tokens: return 0
    votes = [0] * 64
    for token in tokens:
        h = int.from_bytes(hashlib.blake2b(token.encode(), digest_size=8).digest(), "big")
        for bit in range(64): votes[bit] += 1 if (h >> bit) & 1 else -1
    return sum((1 << bit) for bit, vote in enumerate(votes) if vote >= 0)


def deduplicate(rows):
    n = len(rows); uf = UnionFind(n); keys = defaultdict(list)
    norms = [normalized(r["text"]) for r in rows]
    for i, key in enumerate(norms):
        if key: keys[key].append(i)
    exact_groups = [ids for ids in keys.values() if len(ids) > 1]
    for ids in exact_groups:
        for i in ids[1:]: uf.union(ids[0], i)

    # 4-band SimHash candidate generation; verify near copies using word 3-shingle Jaccard.
    bands = defaultdict(list); token_sets = [shingles(r["text"]) for r in rows]
    hashes = [simhash(t) for t in token_sets]
    candidates = set()
    for i, value in enumerate(hashes):
        for band in range(4):
            key = (band, (value >> (band * 16)) & 0xffff)
            bucket = bands[key]
            if len(bucket) < 300:
                for j in bucket:
                    if uf.find(i) == uf.find(j): continue
                    a, b = token_sets[i], token_sets[j]
                    if not a or not b: continue
                    if min(len(norms[i]), len(norms[j])) / max(len(norms[i]), len(norms[j]), 1) < .78: continue
                    if len(a & b) / len(a | b) >= .90:
                        candidates.add((min(i, j), max(i, j)))
                bucket.append(i)
    for i, j in candidates: uf.union(i, j)
    groups = defaultdict(list)
    for i in range(n): groups[uf.find(i)].append(i)
    kept, conflicts = [], []
    moved = defaultdict(int)
    for ids in groups.values():
        group_labels = {rows[i]["label"] for i in ids}
        if len(group_labels) > 1:
            conflicts.append(ids); continue
        ids.sort(key=lambda i: (-SPLIT_PRIORITY[rows[i]["split"]], rows[i]["record_id"]))
        chosen = ids[0]
        for i in ids[1:]:
            if SPLIT_PRIORITY[rows[i]["split"]] < SPLIT_PRIORITY[rows[chosen]["split"]]:
                moved[rows[i]["split"]] += 1
        kept.append(rows[chosen])
    return kept, {"input_records": n, "exact_duplicate_groups": len(exact_groups),
                  "near_duplicate_candidate_pairs_verified": len(candidates),
                  "conflicting_label_groups_dropped": len(conflicts),
                  "records_removed_or_consolidated": n - len(kept),
                  "lower_priority_duplicates_removed": dict(moved),
                  "near_duplicate_rule": "4x16-bit SimHash LSH candidates; normalized word 3-shingle Jaccard >= 0.90 and text length ratio >= 0.78",
                  "bucket_cap": 300}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = source_rows()
    rows, dedupe = deduplicate(rows)
    frame = pd.DataFrame(rows).sort_values(["split", "source", "record_id"])
    for split in ("train", "val", "test"):
        frame[frame.split == split].to_csv(OUT / f"{split}.csv", index=False, encoding="utf-8")
    summary = {"scope": "three-class candidate corpus; not a five-verdict target", "labels": sorted(LABELS),
               "counts": {s: {k: int(v) for k, v in frame[frame.split == s].label.value_counts().items()} for s in ("train", "val", "test")},
               "source_split_counts": {s: {str(k): int(v) for k, v in frame[frame.split == s].source.value_counts().items()} for s in ("train", "val", "test")},
               "language_counts": {s: {str(k): int(v) for k, v in frame[frame.split == s].language.value_counts().items()} for s in ("train", "val", "test")},
               "deduplication": dedupe,
               "limitations": ["SUSPICIOUS and INSUFFICIENT EVIDENCE lack source-native labels and are not fabricated.",
                              "IMC'25 public user reports are weakly labelled smishing reports and may contain false positives.",
                              "Source-card language designation for external Rasheq corpus is English; not per-record language annotation.",
                              "UCI splits are reproducible stratified random partitions; not a temporal or campaign split."]}
    (OUT / "dataset_manifest.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__": main()

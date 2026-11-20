"""
Automated Test for Split Leakage and Group-Aware Partitioning (Phase 9)
=====================================================================
Guarantees:
1. Zero exact SHA-256 collisions across train, validation, and test sets.
2. Zero template cluster overlap: every cluster_id exists in strictly one split.
3. Stratified class balancing is maintained (350/75/75 per class).
"""

import os
import json
import pytest

PROCESSED_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "processed"))
MANIFEST_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "train_eval", "group_aware_split_manifest.json"))


def test_zero_exact_hash_collisions_across_splits():
    train_data = json.load(open(os.path.join(PROCESSED_DIR, "clean_train.json"), encoding="utf-8"))
    val_data = json.load(open(os.path.join(PROCESSED_DIR, "clean_val.json"), encoding="utf-8"))
    test_data = json.load(open(os.path.join(PROCESSED_DIR, "clean_test.json"), encoding="utf-8"))

    train_hashes = {item["sha256"] for item in train_data}
    val_hashes = {item["sha256"] for item in val_data}
    test_hashes = {item["sha256"] for item in test_data}

    assert len(train_hashes.intersection(val_hashes)) == 0, "Exact hash collision between train and val!"
    assert len(train_hashes.intersection(test_hashes)) == 0, "Exact hash collision between train and test!"
    assert len(val_hashes.intersection(test_hashes)) == 0, "Exact hash collision between val and test!"


def test_zero_cluster_leakage_in_manifest():
    assert os.path.exists(MANIFEST_PATH), f"Manifest file missing: {MANIFEST_PATH}"
    manifest = json.load(open(MANIFEST_PATH, encoding="utf-8"))
    samples = manifest["samples"]

    cluster_to_splits = {}
    for s in samples:
        c_id = s["cluster_id"]
        sp = s["group_aware_split"]
        if c_id not in cluster_to_splits:
            cluster_to_splits[c_id] = set()
        cluster_to_splits[c_id].add(sp)

    multi_split_clusters = {cid: sps for cid, sps in cluster_to_splits.items() if len(sps) > 1}
    assert len(multi_split_clusters) == 0, f"Found clusters spanning multiple splits: {multi_split_clusters}"


def test_split_counts_and_balance():
    train_data = json.load(open(os.path.join(PROCESSED_DIR, "clean_train.json"), encoding="utf-8"))
    val_data = json.load(open(os.path.join(PROCESSED_DIR, "clean_val.json"), encoding="utf-8"))
    test_data = json.load(open(os.path.join(PROCESSED_DIR, "clean_test.json"), encoding="utf-8"))

    assert len(train_data) == 1050
    assert len(val_data) == 225
    assert len(test_data) == 225

    for sp_name, data in [("train", train_data), ("val", val_data), ("test", test_data)]:
        counts = {}
        for r in data:
            counts[r["label"]] = counts.get(r["label"], 0) + 1
        expected = 350 if sp_name == "train" else 75
        for lbl in ["legitimate", "phishing", "bec"]:
            assert counts.get(lbl, 0) == expected, f"Imbalanced {lbl} in {sp_name}: {counts.get(lbl, 0)} != {expected}"

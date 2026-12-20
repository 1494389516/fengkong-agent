#!/usr/bin/env python3
"""Validate the source CSV files and build deterministic MLX training splits."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

from prompting import LABEL_TO_DECISION, build_prompt


HERE = Path(__file__).resolve().parent
DEFAULT_SOURCE = Path("/Users/mac/Desktop/ Qwen3.5_0.8B 微调全流程")
EXPECTED_SUBJECT = {"0": "不违规", "1": "淫秽色情"}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def read_and_validate(path: Path) -> tuple[list[dict[str, str]], dict[str, int]]:
    with path.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ["text", "label", "subject"]:
            raise ValueError(
                f"{path.name} 字段必须为 text,label,subject，实际为 {reader.fieldnames}"
            )
        raw_rows = list(reader)

    cleaned: list[dict[str, str]] = []
    seen: dict[str, str] = {}
    stats = {"raw": len(raw_rows), "empty": 0, "duplicate": 0}

    for line_number, row in enumerate(raw_rows, start=2):
        text = normalize_text(row["text"] or "")
        label = (row["label"] or "").strip()
        subject = (row["subject"] or "").strip()

        if not text:
            stats["empty"] += 1
            continue
        if label not in LABEL_TO_DECISION:
            raise ValueError(f"{path.name}:{line_number} 非法 label={label!r}")
        if subject != EXPECTED_SUBJECT[label]:
            raise ValueError(
                f"{path.name}:{line_number} label={label!r} 与 subject={subject!r} 不一致"
            )

        dedup_key = text.casefold()
        previous_label = seen.get(dedup_key)
        if previous_label is not None:
            if previous_label != label:
                raise ValueError(f"{path.name}:{line_number} 重复文本存在标签冲突")
            stats["duplicate"] += 1
            continue
        seen[dedup_key] = label
        cleaned.append({"text": text, "label": label, "subject": subject})

    return cleaned, stats


def stratified_split(
    rows: list[dict[str, str]], validation_ratio: float, seed: int
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    rng = random.Random(seed)
    train: list[dict[str, str]] = []
    validation: list[dict[str, str]] = []

    for label in sorted(LABEL_TO_DECISION):
        group = [row for row in rows if row["label"] == label]
        rng.shuffle(group)
        validation_size = max(1, round(len(group) * validation_ratio))
        validation.extend(group[:validation_size])
        train.extend(group[validation_size:])

    rng.shuffle(train)
    rng.shuffle(validation)
    return train, validation


def to_record(row: dict[str, str]) -> dict[str, Any]:
    decision = LABEL_TO_DECISION[row["label"]]
    sample_id = hashlib.sha256(row["text"].encode("utf-8")).hexdigest()[:16]
    return {
        "id": sample_id,
        "text": row["text"],
        "label": int(row["label"]),
        "subject": row["subject"],
        "decision": decision,
        "messages": [
            {
                "role": "user",
                "content": [{"type": "text", "text": build_prompt(row["text"])}],
            },
            {
                "role": "assistant",
                "content": [{"type": "text", "text": decision}],
            },
        ],
    }


def write_jsonl(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8") as target:
        for row in rows:
            target.write(json.dumps(to_record(row), ensure_ascii=False) + "\n")


def summarize(rows: list[dict[str, str]]) -> dict[str, Any]:
    lengths = sorted(len(row["text"]) for row in rows)
    return {
        "count": len(rows),
        "labels": dict(sorted(Counter(row["label"] for row in rows).items())),
        "subjects": dict(sorted(Counter(row["subject"] for row in rows).items())),
        "char_length": {
            "min": lengths[0],
            "median": lengths[len(lengths) // 2],
            "p95": lengths[int((len(lengths) - 1) * 0.95)],
            "max": lengths[-1],
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--validation-ratio", type=float, default=0.1)
    parser.add_argument("--seed", type=int, default=3407)
    args = parser.parse_args()

    if not 0 < args.validation_ratio < 0.5:
        raise ValueError("--validation-ratio 必须在 (0, 0.5) 范围内")

    train_source = args.source / "df_train.csv"
    test_source = args.source / "df_test.csv"
    for path in (train_source, test_source):
        if not path.is_file():
            raise FileNotFoundError(path)

    train_all, train_cleaning = read_and_validate(train_source)
    test, test_cleaning = read_and_validate(test_source)
    train, validation = stratified_split(
        train_all, validation_ratio=args.validation_ratio, seed=args.seed
    )

    train_keys = {row["text"].casefold() for row in train_all}
    test_keys = {row["text"].casefold() for row in test}
    overlap = train_keys & test_keys
    if overlap:
        raise ValueError(f"训练源与测试集存在 {len(overlap)} 条重复文本，拒绝继续")

    raw_dir = HERE / "data" / "raw"
    processed_dir = HERE / "data" / "processed"
    raw_dir.mkdir(parents=True, exist_ok=True)
    processed_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(train_source, raw_dir / train_source.name)
    shutil.copy2(test_source, raw_dir / test_source.name)

    write_jsonl(processed_dir / "train.jsonl", train)
    write_jsonl(processed_dir / "valid.jsonl", validation)
    write_jsonl(processed_dir / "test.jsonl", test)

    manifest = {
        "seed": args.seed,
        "validation_ratio": args.validation_ratio,
        "source": {
            "directory": str(args.source),
            "df_train.csv": file_sha256(train_source),
            "df_test.csv": file_sha256(test_source),
        },
        "cleaning": {"train_source": train_cleaning, "test_source": test_cleaning},
        "splits": {
            "train": summarize(train),
            "valid": summarize(validation),
            "test": summarize(test),
        },
        "cross_split_overlap": 0,
    }
    manifest_path = processed_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Compare paired base/adapter predictions with McNemar's test."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path


HERE = Path(__file__).resolve().parent


def load_predictions(path: Path) -> dict[str, dict]:
    records: dict[str, dict] = {}
    with path.open("r", encoding="utf-8") as source:
        for line in source:
            record = json.loads(line)
            sample_id = record["id"]
            if sample_id in records:
                raise ValueError(f"{path} 存在重复 id={sample_id}")
            records[sample_id] = record
    return records


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--base",
        type=Path,
        default=HERE / "outputs" / "base-test-predictions.jsonl",
    )
    parser.add_argument(
        "--challenger",
        type=Path,
        default=HERE / "outputs" / "content-risk-v1-test-predictions.jsonl",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=HERE / "outputs" / "base-vs-content-risk-v1.json",
    )
    args = parser.parse_args()

    base = load_predictions(args.base)
    challenger = load_predictions(args.challenger)
    if base.keys() != challenger.keys():
        raise ValueError("两组预测的样本 ID 不完全一致，不能做配对检验")

    base_wrong_challenger_right = 0
    base_right_challenger_wrong = 0
    both_right = 0
    both_wrong = 0

    for sample_id, base_record in base.items():
        challenger_record = challenger[sample_id]
        base_correct = bool(base_record["correct"])
        challenger_correct = bool(challenger_record["correct"])
        if base_correct and challenger_correct:
            both_right += 1
        elif not base_correct and not challenger_correct:
            both_wrong += 1
        elif not base_correct and challenger_correct:
            base_wrong_challenger_right += 1
        else:
            base_right_challenger_wrong += 1

    b = base_wrong_challenger_right
    c = base_right_challenger_wrong
    discordant = b + c
    if discordant:
        chi_square = (max(0, abs(b - c) - 1)) ** 2 / discordant
        p_value = math.erfc(math.sqrt(chi_square / 2))
    else:
        chi_square = None
        p_value = None

    result = {
        "sample_count": len(base),
        "paired_outcomes": {
            "both_right": both_right,
            "both_wrong": both_wrong,
            "base_wrong_challenger_right": b,
            "base_right_challenger_wrong": c,
        },
        "mcnemar_continuity_corrected": {
            "chi_square": round(chi_square, 6) if chi_square is not None else None,
            "p_value": p_value,
            "significant_at_0.05": p_value is not None and p_value < 0.05,
            "challenger_better": b > c,
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Evaluate the base model or a LoRA adapter with strict risk metrics."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from mlx_tune import FastVisionModel

try:
    from .prompting import PASS, REJECT, REVIEW, build_prompt, parse_decision
except ImportError:
    from prompting import PASS, REJECT, REVIEW, build_prompt, parse_decision


HERE = Path(__file__).resolve().parent
DEFAULT_MODEL = HERE / "models" / "Qwen3.5-0.8B-4bit"


def safe_div(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None:
        return None
    if precision + recall == 0:
        return 0.0
    return round(2 * precision * recall / (precision + recall), 6)


def calculate_metrics(predictions: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(predictions)
    tp = sum(p["expected"] == REJECT and p["decision"] == REJECT for p in predictions)
    fp = sum(p["expected"] == PASS and p["decision"] == REJECT for p in predictions)
    tn = sum(p["expected"] == PASS and p["decision"] == PASS for p in predictions)
    fn = sum(p["expected"] == REJECT and p["decision"] == PASS for p in predictions)
    invalid_positive = sum(
        p["expected"] == REJECT and p["decision"] == REVIEW for p in predictions
    )
    invalid_negative = sum(
        p["expected"] == PASS and p["decision"] == REVIEW for p in predictions
    )
    invalid = invalid_positive + invalid_negative
    positives = tp + fn + invalid_positive
    negatives = tn + fp + invalid_negative
    correct = tp + tn

    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, positives)
    negative_precision = safe_div(tn, tn + fn)
    specificity = safe_div(tn, negatives)
    balanced_accuracy = (
        round((recall + specificity) / 2, 6)
        if recall is not None and specificity is not None
        else None
    )

    return {
        "sample_count": total,
        "positives": positives,
        "negatives": negatives,
        "strict_accuracy": safe_div(correct, total),
        "coverage": safe_div(total - invalid, total),
        "invalid_rate": safe_div(invalid, total),
        "precision": precision,
        "recall": recall,
        "f1": f1(precision, recall),
        "negative_precision": negative_precision,
        "specificity": specificity,
        "balanced_accuracy": balanced_accuracy,
        "fpr": safe_div(fp, negatives),
        "fnr": safe_div(fn + invalid_positive, positives),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "invalid": {
            "total": invalid,
            "expected_reject": invalid_positive,
            "expected_pass": invalid_negative,
        },
    }


def load_records(path: Path, limit: int | None) -> list[dict[str, Any]]:
    records = []
    with path.open("r", encoding="utf-8") as source:
        for line in source:
            records.append(json.loads(line))
            if limit is not None and len(records) >= limit:
                break
    if not records:
        raise ValueError(f"评测集为空：{path}")
    return records


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--adapter", type=Path)
    parser.add_argument("--split", choices=["valid", "test"], default="valid")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--max-tokens", type=int, default=8)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    data_path = HERE / "data" / "processed" / f"{args.split}.jsonl"
    if not args.model.is_dir():
        raise FileNotFoundError(args.model)
    if not data_path.is_file():
        raise FileNotFoundError(f"{data_path} 不存在，请先运行 prepare_data.py")
    if args.adapter is not None and not args.adapter.is_dir():
        raise FileNotFoundError(args.adapter)

    run_name = args.adapter.name if args.adapter else "base"
    suffix = f"-limit{args.limit}" if args.limit is not None else ""
    output_dir = HERE / "outputs"
    output_dir.mkdir(parents=True, exist_ok=True)
    predictions_path = args.output or (
        output_dir / f"{run_name}-{args.split}{suffix}-predictions.jsonl"
    )
    summary_path = predictions_path.with_suffix(".metrics.json")

    records = load_records(data_path, args.limit)
    model, _ = FastVisionModel.from_pretrained(
        str(args.model),
        max_seq_length=1024,
    )
    if args.adapter is not None:
        model.load_adapter(str(args.adapter))
    FastVisionModel.for_inference(model)

    predictions: list[dict[str, Any]] = []
    started = time.time()
    with predictions_path.open("w", encoding="utf-8") as target:
        for index, record in enumerate(records, start=1):
            sample_started = time.time()
            raw_output = model.generate(
                prompt=build_prompt(record["text"]),
                max_tokens=args.max_tokens,
                temperature=0.0,
                verbose=False,
            )
            decision = parse_decision(raw_output)
            prediction = {
                "id": record["id"],
                "expected": record["decision"],
                "decision": decision,
                "raw_output": raw_output,
                "correct": decision == record["decision"],
                "latency_seconds": round(time.time() - sample_started, 6),
                "text": record["text"],
            }
            predictions.append(prediction)
            target.write(json.dumps(prediction, ensure_ascii=False) + "\n")
            target.flush()
            if index % 25 == 0 or index == len(records):
                elapsed = time.time() - started
                print(
                    f"progress={index}/{len(records)} "
                    f"throughput={index / elapsed:.3f} samples/s"
                )

    metrics = calculate_metrics(predictions)
    elapsed = time.time() - started
    summary = {
        "run": run_name,
        "model": str(args.model.resolve()),
        "adapter": str(args.adapter.resolve()) if args.adapter else None,
        "split": args.split,
        "metrics": metrics,
        "elapsed_seconds": round(elapsed, 3),
        "throughput_samples_per_second": round(len(records) / elapsed, 6),
        "predictions": str(predictions_path.resolve()),
    }
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"EVALUATION_READY={summary_path}")

    # Work around mlx-vlm 0.6.14's CPython/Metal shutdown crash.
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)


if __name__ == "__main__":
    main()

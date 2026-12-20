#!/usr/bin/env python3
"""Fine-tune Qwen3.5-0.8B with completion-only QLoRA on Apple MLX."""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from mlx_tune import FastVisionModel, UnslothVisionDataCollator, VLMSFTTrainer
from mlx_tune.vlm import VLMSFTConfig


HERE = Path(__file__).resolve().parent
DEFAULT_MODEL = HERE / "models" / "Qwen3.5-0.8B-4bit"
DEFAULT_DATA = HERE / "data" / "processed" / "train.jsonl"

# Qwen3.5 alternates Gated DeltaNet and full-attention blocks. The standard
# q/k/v/o list reaches only six full-attention blocks, so include DeltaNet
# projections as well as MLP projections.
TARGET_MODULES = [
    "q_proj",
    "k_proj",
    "v_proj",
    "o_proj",
    "in_proj_qkv",
    "in_proj_z",
    "in_proj_a",
    "in_proj_b",
    "out_proj",
    "gate_proj",
    "up_proj",
    "down_proj",
]


class BoundedTextCollator(UnslothVisionDataCollator):
    """Keep instruction and completion tokens while bounding Metal memory."""

    def __init__(self, model, processor, max_length: int = 1024):
        super().__init__(model, processor)
        self.max_length = max_length

    def __call__(self, samples: list[dict]) -> dict:
        import mlx.core as mx

        batch = super().__call__(samples)
        input_ids = batch["input_ids"]
        sequence_length = input_ids.shape[-1]
        if sequence_length <= self.max_length:
            return batch

        # The instruction is at the beginning and the assistant label is at
        # the end. Preserve both and drop only the middle of unusually long text.
        prefix_length = self.max_length // 4
        suffix_length = self.max_length - prefix_length

        def trim(value):
            if (
                hasattr(value, "shape")
                and value.ndim >= 1
                and value.shape[-1] == sequence_length
            ):
                return mx.concatenate(
                    [value[..., :prefix_length], value[..., -suffix_length:]],
                    axis=-1,
                )
            return value

        return {key: trim(value) for key, value in batch.items()}


class StableVLMSFTTrainer(VLMSFTTrainer):
    """MLX-Tune loop with cache control and recoverable adapter checkpoints."""

    def __init__(self, *args, checkpoint_every: int = 50, **kwargs):
        super().__init__(*args, **kwargs)
        self.checkpoint_every = checkpoint_every

    def _train_with_collator(self, trainer, total_steps):
        import mlx.core as mx
        import mlx.nn as nn
        from mlx.utils import tree_map
        from tqdm import tqdm

        grad_accum = self.gradient_accumulation_steps
        progress = tqdm(range(total_steps), desc="Training")
        total_loss = 0.0
        step = 0
        micro_step = 0
        accum_loss_arr = mx.zeros((), dtype=mx.float32)
        loss_and_grad_fn = nn.value_and_grad(trainer.model, trainer.loss_fn)
        accumulated_grads = None

        while step < total_steps:
            for index in range(0, len(self.train_dataset), self.batch_size):
                if step >= total_steps:
                    break

                samples = self.train_dataset[index : index + self.batch_size]
                batch = self.data_collator(samples)
                loss, grads = loss_and_grad_fn(trainer.model, batch)

                if accumulated_grads is None:
                    accumulated_grads = grads
                else:
                    accumulated_grads = tree_map(
                        lambda accumulated, current: accumulated + current,
                        accumulated_grads,
                        grads,
                    )
                accum_loss_arr = accum_loss_arr + loss.astype(mx.float32)
                mx.eval(accumulated_grads, accum_loss_arr)
                micro_step += 1

                if micro_step < grad_accum:
                    # The upstream loop retains Metal allocations until pressure
                    # becomes critical on 16 GB systems.
                    mx.clear_cache()
                    continue

                averaged_grads = tree_map(
                    lambda gradient: gradient / grad_accum,
                    accumulated_grads,
                )
                trainer.optimizer.update(trainer.model, averaged_grads)
                mx.eval(trainer.model, trainer.optimizer.state)

                loss_value = float(accum_loss_arr.item()) / grad_accum
                total_loss += loss_value
                step += 1
                micro_step = 0
                accum_loss_arr = mx.zeros((), dtype=mx.float32)
                accumulated_grads = None
                mx.clear_cache()

                progress.update(1)
                progress.set_postfix(
                    loss=f"{loss_value:.4f}",
                    avg_loss=f"{total_loss / step:.4f}",
                )

                if self.checkpoint_every and step % self.checkpoint_every == 0:
                    checkpoint = Path(self.output_dir) / f"checkpoint-{step:04d}"
                    self.wrapper.save_pretrained(str(checkpoint))
                    print(f"\nCHECKPOINT_READY={checkpoint}")
                    mx.clear_cache()

        progress.close()
        average_loss = total_loss / max(step, 1)
        print(f"\nTraining complete! Average loss: {average_loss:.4f}")
        return SimpleNamespace(
            metrics={"train_loss": average_loss, "train_runtime": 0}
        )


def load_training_data(path: Path, seed: int, limit: int | None) -> list[dict]:
    rows: list[dict] = []
    with path.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            record = json.loads(line)
            if "messages" not in record:
                raise ValueError(f"{path}:{line_number} 缺少 messages")
            rows.append({"messages": record["messages"]})

    random.Random(seed).shuffle(rows)
    if limit is not None:
        rows = rows[:limit]
    if not rows:
        raise ValueError("训练集为空")
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--output", type=Path, default=HERE / "adapters" / "content-risk-v1")
    parser.add_argument("--steps", type=int, default=400)
    parser.add_argument("--rank", type=int, default=8)
    parser.add_argument("--learning-rate", type=float, default=1e-4)
    parser.add_argument("--gradient-accumulation", type=int, default=4)
    parser.add_argument("--max-length", type=int, default=1024)
    parser.add_argument("--checkpoint-every", type=int, default=50)
    parser.add_argument("--seed", type=int, default=3407)
    parser.add_argument("--limit", type=int)
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="只使用 16 条样本训练 3 步，验证反向传播与 adapter 保存",
    )
    args = parser.parse_args()

    if args.smoke:
        args.steps = 3
        args.limit = 16
        args.gradient_accumulation = 1
        if args.output == HERE / "adapters" / "content-risk-v1":
            args.output = HERE / "adapters" / "smoke"

    if min(args.steps, args.rank, args.gradient_accumulation, args.max_length) < 1:
        raise ValueError("steps、rank、gradient-accumulation 和 max-length 必须为正整数")
    if not args.model.is_dir():
        raise FileNotFoundError(args.model)
    if not args.data.is_file():
        raise FileNotFoundError(args.data)

    dataset = load_training_data(args.data, args.seed, args.limit)
    run_dir = args.output.parent / f"{args.output.name}-run"

    print(f"model={args.model}")
    print(f"samples={len(dataset)}, steps={args.steps}, rank={args.rank}")
    print(
        f"learning_rate={args.learning_rate}, "
        f"gradient_accumulation={args.gradient_accumulation}"
    )
    print(f"target_modules={TARGET_MODULES}")

    started = time.time()
    model, processor = FastVisionModel.from_pretrained(
        str(args.model),
        max_seq_length=args.max_length,
    )
    model = FastVisionModel.get_peft_model(
        model,
        finetune_vision_layers=False,
        finetune_language_layers=True,
        finetune_attention_modules=True,
        finetune_mlp_modules=True,
        r=args.rank,
        target_modules=TARGET_MODULES,
        lora_alpha=args.rank,
        lora_dropout=0.0,
        bias="none",
        random_state=args.seed,
    )
    FastVisionModel.for_training(model)

    trainer = StableVLMSFTTrainer(
        model=model,
        tokenizer=processor,
        data_collator=BoundedTextCollator(
            model,
            processor,
            max_length=args.max_length,
        ),
        train_dataset=dataset,
        checkpoint_every=args.checkpoint_every,
        args=VLMSFTConfig(
            per_device_train_batch_size=1,
            gradient_accumulation_steps=args.gradient_accumulation,
            max_steps=args.steps,
            learning_rate=args.learning_rate,
            logging_steps=1,
            output_dir=str(run_dir),
            max_length=args.max_length,
            train_on_completions=True,
            seed=args.seed,
        ),
    )
    stats = trainer.train()
    model.save_pretrained(str(args.output))

    metadata = {
        "base_model": str(args.model.resolve()),
        "training_data": str(args.data.resolve()),
        "samples": len(dataset),
        "steps": args.steps,
        "rank": args.rank,
        "lora_alpha": args.rank,
        "learning_rate": args.learning_rate,
        "gradient_accumulation_steps": args.gradient_accumulation,
        "max_length": args.max_length,
        "checkpoint_every": args.checkpoint_every,
        "target_modules": TARGET_MODULES,
        "train_on_completions": True,
        "seed": args.seed,
        "metrics": stats.metrics,
        "elapsed_seconds": round(time.time() - started, 3),
    }
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "training_metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(metadata, ensure_ascii=False, indent=2))
    print(f"ADAPTER_READY={args.output}")

    # mlx-vlm 0.6.14 can abort during CPython finalization after Metal use.
    # All artifacts are flushed above; bypass finalizers until upstream fixes it.
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)


if __name__ == "__main__":
    main()

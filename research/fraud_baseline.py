#!/usr/bin/env python3
"""离线实验:公开电商欺诈数据上的分类与异常检测基线,和规则对比。不接入在线判定。

数据要自己下载(Kaggle vbinh002/fraud-ecommerce,许可证未注明,不随仓库分发):
  python3 research/fraud_baseline.py --data 目录   # 目录里有 Fraud_Data.csv 和 IpAddress_to_Country.csv

防泄漏:特征只用下单当时已发生的事件;按下单时间切分;训练范围和阈值只看验证集;
测试集只用来报告。类别频次只从训练集统计。
"""
import argparse
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
VALID_FROM, TEST_FROM = pd.Timestamp("2015-06-01"), pd.Timestamp("2015-08-01")
BURST_END = pd.Timestamp("2015-02-01")  # 1 月是一波批量注册,单独看它会高估效果。
NUMERIC = ["amount", "age", "signup_to_order", "order_hour", "order_weekday", "signup_hour", "signup_weekday"]
DEVICE = ["device_accounts", "device_orders", "ip_accounts", "since_other_account"]
CATEGORY = ["source", "browser", "sex", "country"]
TARGET_FPR = (0.01, 0.05)
SEED = 0


def load(folder):
    orders = pd.read_csv(folder / "Fraud_Data.csv", parse_dates=["signup_time", "purchase_time"])
    ranges = pd.read_csv(folder / "IpAddress_to_Country.csv").sort_values("lower_bound_ip_address")
    at = np.searchsorted(ranges["lower_bound_ip_address"], orders["ip_address"], "right") - 1
    known = (at >= 0) & (orders["ip_address"].to_numpy() <= ranges["upper_bound_ip_address"].to_numpy()[at])
    orders["country"] = np.where(known, ranges["country"].to_numpy()[at], "unknown")
    return orders.sort_values(["purchase_time", "user_id"], ignore_index=True)


def features(orders):
    """每单一行,只看下单时刻及之前的注册和订单。同一时刻先注册后下单。"""
    users, devices, ips = (orders[c].tolist() for c in ("user_id", "device_id", "ip_address"))
    events = sorted([(t, 0, i) for i, t in enumerate(orders["signup_time"])]
                    + [(t, 1, i) for i, t in enumerate(orders["purchase_time"])])
    on_device, on_ip = defaultdict(set), defaultdict(set)
    order_count, last_seen = defaultdict(int), defaultdict(dict)
    rows = [None] * len(orders)
    for when, is_order, i in events:
        user, device, ip = users[i], devices[i], ips[i]
        if is_order:
            others = [t for u, t in last_seen[device].items() if u != user]
            rows[i] = (len(on_device[device] | {user}), order_count[device], len(on_ip[ip] | {user}),
                       (when - max(others)).total_seconds() if others else np.nan)
            order_count[device] += 1
        on_device[device].add(user)
        on_ip[ip].add(user)
        last_seen[device][user] = when
    table = pd.DataFrame(rows, columns=DEVICE, dtype=float)
    table["amount"], table["age"] = orders["purchase_value"], orders["age"]
    table["signup_to_order"] = (orders["purchase_time"] - orders["signup_time"]).dt.total_seconds()
    for name, column in (("order", "purchase_time"), ("signup", "signup_time")):
        table[name + "_hour"], table[name + "_weekday"] = orders[column].dt.hour, orders[column].dt.day_of_week
    return table


def encode(orders, table, train):
    """类别换成训练集里的出现次数,没见过的记 0。"""
    table = table.copy()
    for column in CATEGORY:
        table[column] = orders[column].map(orders.loc[train, column].value_counts()).fillna(0)
    return table[DEVICE + NUMERIC + CATEGORY]


def classifier(x, y):
    from sklearn.ensemble import HistGradientBoostingClassifier
    model = HistGradientBoostingClassifier(random_state=SEED, max_iter=200, learning_rate=0.05,
                                           min_samples_leaf=100, early_stopping=True).fit(x, y)
    return lambda part: model.predict_proba(part)[:, 1]


def anomaly(x, _):
    from sklearn.ensemble import IsolationForest
    model = IsolationForest(n_estimators=200, random_state=SEED).fit(x.fillna(-1))
    return lambda part: -model.score_samples(part.fillna(-1))


def flag_metrics(y, flagged):
    hit = int((flagged & y).sum())
    return {"recall": hit / y.sum(), "precision": hit / max(1, flagged.sum()),
            "fpr": (flagged & ~y).sum() / (~y).sum(), "hit": hit}


def auc_interval(y, score, baseline, rounds=300):
    """AUC 及它与 baseline 之差的 95% 自助法区间。"""
    from sklearn.metrics import roc_auc_score
    rng, values = np.random.default_rng(SEED), []
    for _ in range(rounds):
        pick = rng.integers(0, len(y), len(y))
        auc = roc_auc_score(y[pick], score[pick])
        values.append((auc, auc - roc_auc_score(y[pick], baseline[pick])))
    return np.percentile(values, [2.5, 97.5], axis=0).T


def evaluate(orders):
    from sklearn.metrics import average_precision_score, roc_auc_score
    y, when = orders["class"].to_numpy() == 1, orders["purchase_time"]
    raw = features(orders)
    before = (when < VALID_FROM).to_numpy()
    valid = ((when >= VALID_FROM) & (when < TEST_FROM)).to_numpy()
    test = (when >= TEST_FROM).to_numpy()
    ranges = {"1–5 月": before, "2–5 月": before & (when >= BURST_END).to_numpy()}
    accounts = raw["device_accounts"].to_numpy()
    count = accounts[test]
    summary = {"test": (int(test.sum()), int(y[test].sum())), "models": [], "flags": []}

    def fit(build, columns):
        best = None
        for name, train in ranges.items():
            x = encode(orders, raw, train)[columns]
            score = build(x[train], y[train])
            quality = average_precision_score(y[valid], score(x[valid]))
            if best is None or quality > best[0]:
                best = (quality, name, score(x[valid]), score(x[test]))
        return best[1:]

    everything = DEVICE + NUMERIC + CATEGORY
    for name, build, columns in (("分类模型", classifier, everything), ("异常检测", anomaly, everything),
                                 ("分类模型,去掉设备和 IP 关联特征", classifier, NUMERIC + CATEGORY)):
        chosen, on_valid, on_test = fit(build, columns)
        auc, gain = auc_interval(y[test], on_test, count)
        summary["models"].append((name, chosen, roc_auc_score(y[test], on_test), auc, gain,
                                  average_precision_score(y[test], on_test)))
        if columns is everything:
            for fpr in TARGET_FPR:
                cut = np.quantile(on_valid[~y[valid]], 1 - fpr)
                summary["flags"].append(("%s,验证集误伤 %d%%" % (name, 100 * fpr), flag_metrics(y[test], on_test > cut)))
    summary["models"].append(("只用同设备账号数", "不训练", roc_auc_score(y[test], count),
                              None, None, average_precision_score(y[test], count)))
    for least in (2, 3):
        summary["flags"].append(("规则:同设备 >= %d 个账号" % least, flag_metrics(y[test], count >= least)))
    fast = raw["signup_to_order"].to_numpy()[test] <= 5
    summary["flags"].append(("规则:注册后 5 秒内下单", flag_metrics(y[test], fast)))
    return summary


def report(summary):
    total, fraud = summary["test"]
    lines = ["# 欺诈识别离线基线", "",
             "测试集:2015-08 起 %d 单,欺诈 %d 单(%.2f%%)。公开数据,来源未说明,不代表真实业务效果。" % (
                 total, fraud, 100 * fraud / total), "",
             "| 方法 | 训练范围(验证集选定) | AUC(95% 区间) | 比只用设备账号数高 | PR-AUC |", "|---|---|---|---|---|"]
    for name, chosen, auc, interval, gain, ap in summary["models"]:
        lines.append("| %s | %s | %.3f%s | %s | %.3f |" % (
            name, chosen, auc, "" if interval is None else "(%.3f–%.3f)" % tuple(interval),
            "—" if gain is None else "%+.3f 到 %+.3f" % tuple(gain), ap))
    lines += ["", "| 判定方式 | 抓到的欺诈 | 标记中真是欺诈的 | 误伤率 |", "|---|---|---|---|"]
    lines += ["| %s | %d(%.1f%%) | %.1f%% | %.2f%% |" % (
        name, m["hit"], 100 * m["recall"], 100 * m["precision"], 100 * m["fpr"]) for name, m in summary["flags"]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "out" / "fraud_baseline")
    args = parser.parse_args()
    text = report(evaluate(load(args.data)))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()

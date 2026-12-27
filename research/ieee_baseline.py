#!/usr/bin/env python3
"""离线实验:IEEE-CIS 交易数据上的分类与异常检测基线,和规则对比。不接入在线判定。

数据要自己下载(Kaggle 竞赛 ieee-fraud-detection,受竞赛条款约束,不随仓库分发):
  python3 research/ieee_baseline.py --data 目录   # 目录里有 train_transaction.csv 和 train_identity.csv

按时间切分:前 120 天训练,之后 30 天选阈值,最后约 32 天只用来报告。
C、D、M、V、id 列是数据方算好的匿名特征,无法核实是否只用了交易当时的信息,所以另跑一组不用它们的对照。
"""
import argparse
from bisect import bisect_left
from pathlib import Path

import numpy as np
import pandas as pd

if __package__:
    from research.fraud_baseline import ROOT, SEED, TARGET_FPR, auc_interval, flag_metrics
else:
    from fraud_baseline import ROOT, SEED, TARGET_FPR, auc_interval, flag_metrics

DAY = 86400
VALID_FROM, TEST_FROM = 121, 151  # 数据从第 1 天开始。
HISTORY = ["card_before", "card_last_day", "since_card", "amount_ratio"]
BASIC = ["TransactionAmt", "dist1", "dist2", "hour", "ProductCD", "card1", "card2", "card3", "card4", "card5",
         "card6", "addr1", "addr2", "P_emaildomain", "R_emaildomain", "DeviceType", "DeviceInfo"]
CODES = ["card1", "card2", "card3", "card5", "addr1", "addr2"]  # 数字只是编号,按类别处理。


def load(folder):
    numbers = {"V%d" % n: "float32" for n in range(1, 340)}
    orders = pd.read_csv(folder / "train_transaction.csv", dtype=numbers)
    orders = orders.merge(pd.read_csv(folder / "train_identity.csv"), on="TransactionID", how="left",
                          validate="one_to_one")
    return orders.sort_values(["TransactionDT", "TransactionID"], ignore_index=True)


def history(orders):
    """同一张卡(card1+card2+addr1 近似)此前的交易。同一秒的交易互相看不到。"""
    keys = orders[["card1", "card2", "addr1"]].fillna(-1).apply(tuple, axis=1)
    seen, rows, pending = {}, [], []
    for key, when, amount in zip(keys, orders["TransactionDT"].tolist(), orders["TransactionAmt"].tolist()):
        if pending and pending[0][1] != when:
            for k, t, a in pending:
                times, total = seen.get(k, ([], 0.0))
                times.append(t)
                seen[k] = (times, total + a)
            pending = []
        times, total = seen.get(key, ([], 0.0))
        recent = len(times) - bisect_left(times, when - DAY)
        rows.append((len(times), recent, when - times[-1] if times else np.nan,
                     amount * len(times) / total if total else np.nan))
        pending.append((key, when, amount))
    return pd.DataFrame(rows, columns=HISTORY, index=orders.index, dtype=float)


def encode(orders, train):
    """类别换成训练集里的出现次数,没见过的记 0,缺失保持缺失。"""
    table = {}
    for column in orders.columns.drop(["TransactionID", "TransactionDT", "isFraud"]):
        values = orders[column]
        if column in CODES or not pd.api.types.is_numeric_dtype(values):
            counts = values[train].value_counts()
            values = values.map(counts).astype(float).where(values.isna() | values.isin(counts.index), 0)
        table[column] = values.astype("float32")
    return pd.DataFrame(table)


def client(orders):
    """近似客户:同一张卡 + 地址 + 开卡日(D1 是距开卡的天数)。缺失当作一个单独的取值。只用来划分新老客户,不进模型。"""
    opened = orders["TransactionDT"] // DAY - orders["D1"]
    parts = [part.fillna(-9999).astype(int).astype(str) for part in (orders["card1"], orders["addr1"], opened)]
    return parts[0] + "/" + parts[1] + "/" + parts[2]


def classifier(x, y):
    from lightgbm import LGBMClassifier  # 直接用 float32,sklearn 的同类模型在 7GB 内存上放不下。
    return LGBMClassifier(n_estimators=400, learning_rate=0.05, num_leaves=63, min_child_samples=100,
                          colsample_bytree=0.5, reg_lambda=1.0, random_state=SEED, deterministic=True,
                          force_row_wise=True, verbose=-1).fit(x, y)


def explain(model, part, top=5):
    """每笔交易贡献最大的特征(TreeSHAP,对数几率)。正数推高风险。只说明模型怎么算的,不是欺诈的原因。"""
    values = model.booster_.predict(part, pred_contrib=True)[:, :-1]  # 最后一列是基准值。
    names = np.array(part.columns)
    return [[(names[j], float(row[j])) for j in np.argsort(-np.abs(row), kind="stable")[:top]] for row in values]


def small_tree(x, y):
    """三层决策树,最多 8 条可以直接写成规则的条件,当作较强的规则对照。"""
    from sklearn.tree import DecisionTreeClassifier
    return DecisionTreeClassifier(max_depth=3, min_samples_leaf=500, random_state=SEED).fit(x, y)


def anomaly(x, _):
    from sklearn.ensemble import IsolationForest
    middle = x.median()
    model = IsolationForest(n_estimators=200, random_state=SEED).fit(x.fillna(middle))
    return lambda part: -model.score_samples(part.fillna(middle))


def risk(model, part):
    return model.predict_proba(part)[:, 1] if hasattr(model, "predict_proba") else model(part)


def at_fpr(y, score, fpr):
    return flag_metrics(y, score > np.quantile(score[~y], 1 - fpr))


def evaluate(orders):
    from sklearn.metrics import average_precision_score, roc_auc_score
    y, day = orders["isFraud"].to_numpy() == 1, orders["TransactionDT"].to_numpy() / DAY
    train, valid, test = day < VALID_FROM, (day >= VALID_FROM) & (day < TEST_FROM), day >= TEST_FROM
    past = history(orders)
    who, amount, ids = client(orders), orders["TransactionAmt"].to_numpy(), orders["TransactionID"].to_numpy()
    x = pd.concat([encode(orders, train), past.astype("float32")], axis=1)
    x["hour"] = (orders["TransactionDT"] // 3600 % 24).astype("float32")
    del orders  # 原始表约 2GB,训练前先释放。
    fresh = ~who[test].isin(set(who[~test])).to_numpy()
    summary = {"test": (int(test.sum()), int(y[test].sum())), "models": [], "flags": [],
               "fresh": (int(fresh.sum()), int(y[test][fresh].sum()))}
    everything, plain = list(x.columns), BASIC + HISTORY
    scores = {}
    for name, build, columns in (("三层决策树(可写成规则)", small_tree, everything),
                                 ("三层决策树,不用匿名特征", small_tree, plain),
                                 ("分类模型", classifier, everything),
                                 ("分类模型,不用匿名特征", classifier, plain),
                                 ("异常检测", anomaly, everything),
                                 ("异常检测,不用匿名特征", anomaly, plain)):
        model = build(x.loc[train, columns], y[train])
        on_valid, on_test = (risk(model, x.loc[part, columns]) for part in (valid, test))
        scores[name] = on_test
        if name == "分类模型,不用匿名特征":  # 匿名特征的贡献人看不懂,只归因这个模型。
            riskiest = np.argsort(-on_test, kind="stable")[:5]
            summary["cases"] = [(int(ids[test][i]), bool(y[test][i]), why) for i, why in zip(
                riskiest, explain(model, x.loc[test, plain].iloc[riskiest]))]
        base = scores["三层决策树(可写成规则)"]
        auc, gain = auc_interval(y[test], on_test, base)
        summary["models"].append((name, roc_auc_score(y[test], on_test), auc, None if on_test is base else gain,
                                  average_precision_score(y[test], on_test),
                                  roc_auc_score(y[test][fresh], on_test[fresh])))
        for fpr in TARGET_FPR:
            cut = np.quantile(on_valid[~y[valid]], 1 - fpr)
            summary["flags"].append(("%s,验证集误伤 %d%%" % (name, 100 * fpr), flag_metrics(y[test], on_test > cut)))
    for name in ("分类模型", "分类模型,不用匿名特征"):
        same = at_fpr(y[test], scores[name], summary["flags"][0][1]["fpr"])
        summary["flags"].append((name + ",误伤率调到和三层决策树一样(只作对比)", same))
    busy = past["card_last_day"].to_numpy()
    for name, flagged in (("规则:单笔金额超过训练集 95% 分位", amount > np.quantile(amount[train], 0.95)),
                          ("规则:同卡 24 小时内已有 5 笔以上", busy >= 5)):
        summary["flags"].append((name, flag_metrics(y[test], flagged[test])))
    return summary


def report(summary):
    (total, fraud), (new, new_fraud) = summary["test"], summary["fresh"]
    lines = ["# IEEE-CIS 欺诈识别离线基线", "",
             "测试集:最后约 32 天 %d 笔,欺诈 %d 笔(%.2f%%)。其中新客户 %d 笔,欺诈 %d 笔。" % (
                 total, fraud, 100 * fraud / total, new, new_fraud), "",
             "| 方法 | AUC(95% 区间) | 比三层决策树高 | PR-AUC | 只看新客户的 AUC |", "|---|---|---|---|---|"]
    for name, auc, interval, gain, ap, fresh in summary["models"]:
        lines.append("| %s | %.3f(%.3f–%.3f) | %s | %.3f | %.3f |" % (
            name, auc, *interval, "—" if gain is None else "%+.3f 到 %+.3f" % tuple(gain), ap, fresh))
    lines += ["", "| 判定方式 | 抓到的欺诈 | 标记中真是欺诈的 | 误伤率 |", "|---|---|---|---|"]
    lines += ["| %s | %d(%.1f%%) | %.1f%% | %.2f%% |" % (
        name, m["hit"], 100 * m["recall"], 100 * m["precision"], 100 * m["fpr"]) for name, m in summary["flags"]]
    lines += ["", "三层决策树最多只有 8 个分数,验证集误伤 1% 和 5% 可能落在同一个阈值上,两行结果会相同。"]
    lines += ["", "## 单笔归因:风险分最高的 5 笔(不用匿名特征的分类模型)", "",
              "数值是对数几率,正数推高风险。类别列按训练集出现次数编码。只说明模型怎么算的,不是欺诈的原因。", "",
              "| 交易 | 实际 | 贡献最大的特征 |", "|---|---|---|"]
    lines += ["| %d | %s | %s |" % (case, "欺诈" if fraud else "正常", "、".join("%s %+.2f" % pair for pair in why))
              for case, fraud, why in summary["cases"]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "out" / "ieee_baseline")
    args = parser.parse_args()
    text = report(evaluate(load(args.data)))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()

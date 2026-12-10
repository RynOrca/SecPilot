# -*- coding: utf-8 -*-
"""汇总一次生成层评测：准确率 + KVCache 命中率（从服务端日志增量行解析）。"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def pct(values):
    vals = [v for v in values if v is not None]
    return round(sum(vals) / len(vals), 4) if vals else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--log", default=str(Path(__file__).resolve().parents[1] / "data" / "export" / "logs" / "main_app.log"))
    ap.add_argument("--skip", type=int, default=0)
    args = ap.parse_args()

    gen_path = Path(args.results_dir) / "generation.jsonl"
    records = [json.loads(l) for l in gen_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    ok = [r for r in records if not r.get("error")]
    n = len(ok)
    micro_hits = sum(r.get("key_fact_hits", 0) for r in ok)
    micro_total = sum(r.get("key_fact_total", 0) for r in ok)
    print("==== 准确率 ====")
    print(f"题数={n}  micro_coverage={round(micro_hits/micro_total,4) if micro_total else None}"
          f"  macro_coverage={pct([r.get('key_fact_coverage') for r in ok])}")
    print(f"full_cover={sum(1 for r in ok if r.get('key_fact_coverage')==1.0)}/{n}"
          f"  citation_valid={pct([float(bool(r.get('citation_valid'))) for r in ok])}"
          f"  degraded={pct([float(bool(r.get('degraded'))) for r in ok])}"
          f"  route_hit={pct([float(bool(r.get('route_hit'))) for r in ok])}")
    hall = sum(1 for r in ok if r.get("hallucinated_ids_system") or r.get("hallucinated_ids_independent"))
    print(f"hallucinated={hall}/{n}")
    bad = [(r["id"], r.get("key_fact_coverage"), r.get("missed_facts")) for r in ok if r.get("key_fact_coverage", 0) < 1.0]
    if bad:
        print("未全中:", bad)

    print("==== KVCache（本次运行增量日志）====")
    log = Path(args.log)
    hit_sum = tot_sum = 0
    calls = []
    if log.exists():
        lines = log.read_text(encoding="utf-8", errors="ignore").splitlines()[args.skip:]
        pat = re.compile(r"KVCache\[generate\] 命中 (\d+)/(\d+)")
        for line in lines:
            m = pat.search(line)
            if m:
                h, t = int(m.group(1)), int(m.group(2))
                hit_sum += h
                tot_sum += t
                calls.append(round(h / t * 100, 1) if t else 0.0)
    if calls:
        print(f"generate 调用={len(calls)}  聚合命中={hit_sum}/{tot_sum}"
              f"={round(hit_sum/tot_sum*100,1) if tot_sum else 0}%")
        print(f"单题命中率%={calls}")
        warm = [c for c in calls if c > 0]
        print(f"暖态均值={round(sum(warm)/len(warm),1) if warm else 0}%  冷启动/过期miss={calls.count(0.0)}次")
    else:
        print("无 KVCache 日志行（检查 --skip 或日志路径）")


if __name__ == "__main__":
    main()
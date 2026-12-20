#!/usr/bin/env python3
"""Pilot accuracy report from the label export (GET /labels/export, ADMIN).

Reads the de-identified export (rule codes, levels, verdicts; no names, messages or domains)
and prints how well the rules did against the analysts' verdicts.

  # from a saved export file
  python3 scripts/pilot-report.py export.json
  # straight from a server (token in the environment, never on the command line)
  PG_TOKEN=... python3 scripts/pilot-report.py --url http://127.0.0.1:8080
  # also write the rows as CSV
  python3 scripts/pilot-report.py export.json --csv rows.csv
  python3 scripts/pilot-report.py --selftest

Only decisive labels count (TRUE_POSITIVE / FALSE_POSITIVE). UNDETERMINED and, by default,
NO_MAJORITY labels are left out. Small samples are only indicative: the 95 % intervals show how
wide the doubt is, and the report says so when fewer than 100 decisive labels exist.
"""
import argparse, csv, json, math, os, sys, urllib.error, urllib.request

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CONF_ORDER = {"NO_MAJORITY": 0, "SINGLE": 1, "MAJORITY": 2, "UNANIMOUS": 3}


def fetch(url, token):
    base = url.rstrip("/")
    if not base.endswith("/api/v1"):
        base += "/api/v1"
    items, after = [], None
    while True:
        q = "/labels/export?limit=1000" + (f"&after={after}" if after else "")
        req = urllib.request.Request(base + q, headers={"Authorization": "Bearer " + token})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                d = json.load(r)
        except urllib.error.HTTPError as e:
            sys.exit(f"HTTP {e.code} from {base + q.split('?')[0]} (token valid and ADMIN? base URL right?)")
        except urllib.error.URLError as e:
            sys.exit(f"cannot reach {base}: {e.reason}")
        items += d["items"]
        after = d.get("next_after")
        if not after:
            return items


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (c - m) / d), min(1.0, (c + m) / d)


def pct(k, n):
    if n == 0:
        return "–"
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.0f}% ({k}/{n}, 95% {100 * lo:.0f}–{100 * hi:.0f}%)"


def analyse(items, threshold="HIGH", min_conf="SINGLE"):
    rows = [i for i in items if i.get("verdict") in ("TRUE_POSITIVE", "FALSE_POSITIVE")
            and CONF_ORDER.get(i.get("label_confidence"), 1) >= CONF_ORDER[min_conf]
            and i.get("level") in LEVELS]
    t = LEVELS.index(threshold)
    tp = fp = fn = tn = 0
    by_level = {l: [0, 0] for l in LEVELS}  # [attacks, total]
    rules = {}
    sampled = {l: [0, 0] for l in LEVELS}
    for r in rows:
        attack = r["verdict"] == "TRUE_POSITIVE"
        flagged = LEVELS.index(r["level"]) >= t
        tp += attack and flagged
        fp += (not attack) and flagged
        fn += attack and not flagged
        tn += (not attack) and not flagged
        b = by_level[r["level"]]; b[1] += 1; b[0] += attack
        if r.get("review_sampled"):
            s = sampled[r["level"]]; s[1] += 1; s[0] += attack
        for code in r.get("rules") or []:
            c = rules.setdefault(code, [0, 0])
            c[1] += 1; c[0] += attack
    return dict(rows=len(rows), tp=tp, fp=fp, fn=fn, tn=tn, by_level=by_level, rules=rules,
                sampled=sampled, threshold=threshold)


def render(a, total_items):
    L = []
    n = a["rows"]
    L.append("# 파일럿 정확도 보고 / Pilot accuracy report\n")
    L.append(f"- 내보낸 케이스 {total_items}건 중 결정 라벨(맞음/오탐) {n}건을 사용했습니다.")
    if n < 100:
        L.append(f"- **표본이 {n}건으로 적습니다(가중치 검토 기준 100건). 아래 비율은 참고만 하세요.**")
    tp, fp, fn, tn = a["tp"], a["fp"], a["fn"], a["tn"]
    L.append(f"\n## 기준선: {a['threshold']} 이상을 '주의'로 본 경우\n")
    L.append("| | 분석가: 공격 | 분석가: 오탐 |\n|---|---|---|")
    L.append(f"| 규칙: 주의 | {tp} | {fp} |\n| 규칙: 주의 아님 | {fn} | {tn} |\n")
    L.append(f"- 정밀도(주의라고 한 것 중 실제 공격): {pct(tp, tp + fp)}")
    L.append(f"- 재현율(실제 공격 중 잡은 것): {pct(tp, tp + fn)}")
    L.append(f"- 오탐률(정상인데 주의로 본 비율): {pct(fp, fp + tn)}\n")
    L.append("## 위험 단계별 공격 비율\n\n| 단계 | 공격 비율 | 무작위 표본 공격 비율 |\n|---|---|---|")
    for l in LEVELS:
        s = a["sampled"][l]
        L.append(f"| {l} | {pct(*a['by_level'][l])} | {pct(*s)} |")
    L.append("\n무작위 표본은 LOW·MEDIUM에서 규칙이 놓친 공격이 얼마나 되는지(미탐)를 가늠합니다.\n")
    L.append("## 규칙별 (발동한 케이스 중 공격 비율)\n\n| 규칙 | 발동 | 공격 비율 |\n|---|---|---|")
    for code, (k, m) in sorted(a["rules"].items(), key=lambda x: -x[1][1]):
        L.append(f"| {code} | {m} | {pct(k, m)} |")
    L.append("\n오탐이 많은 규칙은 가중치를 낮추거나 설명문을 고칠 후보입니다. 라벨 신뢰도(만장일치 비율 등)는 `GET /stats/labels`로 함께 확인하세요.")
    return "\n".join(L)


def write_csv(items, path):
    cols = ["case_id", "verdict", "label_confidence", "votes", "votes_agreeing", "re_reviewed",
            "closed_on", "review_sampled", "level", "score", "engine_version", "rules"]
    with open(path, "w", newline="", encoding="utf-8-sig") as f:  # BOM so Excel reads Korean
        w = csv.writer(f)
        w.writerow(cols)
        for i in items:
            w.writerow([";".join(i.get(c)) if c == "rules" else i.get(c) for c in cols])


def selftest():
    items = []
    def add(v, lvl, rules, conf="UNANIMOUS", sampled=False):
        items.append(dict(case_id=str(len(items)), verdict=v, level=lvl, rules=rules,
                          label_confidence=conf, review_sampled=sampled))
    for _ in range(6): add("TRUE_POSITIVE", "CRITICAL", ["A", "B"])
    for _ in range(2): add("FALSE_POSITIVE", "HIGH", ["A"])
    add("TRUE_POSITIVE", "LOW", [], sampled=True)
    for _ in range(3): add("FALSE_POSITIVE", "LOW", [], sampled=True)
    add("UNDETERMINED", "HIGH", ["A"]); add("TRUE_POSITIVE", "HIGH", ["A"], conf="NO_MAJORITY")
    a = analyse(items, "HIGH", "SINGLE")
    assert (a["tp"], a["fp"], a["fn"], a["tn"]) == (6, 2, 1, 3), a
    assert a["rules"]["A"] == [6, 8] and a["rules"]["B"] == [6, 6], a["rules"]
    assert a["sampled"]["LOW"] == [1, 4]
    lo, hi = wilson(6, 8); assert 0.4 < lo < 0.5 and 0.9 < hi < 1.0
    assert "표본이 12건" in render(a, len(items))
    assert analyse([], "HIGH")["rows"] == 0 and "–" in render(analyse([], "HIGH"), 0)
    print("selftest ok")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to cp949
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", nargs="?", help="export JSON saved from GET /labels/export")
    ap.add_argument("--url", help="server base URL; the ADMIN token is read from PG_TOKEN")
    ap.add_argument("--threshold", default="HIGH", choices=LEVELS)
    ap.add_argument("--min-confidence", default="SINGLE", choices=[c for c in CONF_ORDER if c != "NO_MAJORITY"])
    ap.add_argument("--csv", help="also write the rows to this CSV file")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.url:
        token = os.environ.get("PG_TOKEN")
        if not token:
            sys.exit("set PG_TOKEN in the environment (not on the command line)")
        items = fetch(a.url, token)
    elif a.file:
        d = json.load(open(a.file, encoding="utf-8"))
        items = d["items"] if isinstance(d, dict) else d
    else:
        ap.error("give an export file or --url")
    if a.csv:
        write_csv(items, a.csv)
    print(render(analyse(items, a.threshold, a.min_confidence), len(items)))


if __name__ == "__main__":
    main()

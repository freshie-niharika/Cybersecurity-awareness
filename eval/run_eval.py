"""Evaluation: runs the RULES pipeline (no network, no DB) on eval/dataset.tsv and prints
precision, recall, false-positive rate and a confusion matrix.
'Positive' = predicted Medium or High (set --threshold high to require High).
Only numbers printed by this script may be quoted as accuracy figures, and only for this dataset."""
import argparse, collections, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "backend"))
from app.analyzers import pipeline

ap = argparse.ArgumentParser()
ap.add_argument("--threshold", choices=["medium", "high"], default="medium")
ap.add_argument("--show-errors", action="store_true")
args = ap.parse_args()
need = {"medium": 1, "high": 2}[args.threshold]
LV = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}

rows = []
for line in (pathlib.Path(__file__).parent / "dataset.tsv").read_text(encoding="utf-8").splitlines():
    if line.strip() and not line.startswith("#"):
        label, kind, text = line.split("\t", 2)
        rows.append((label, kind, text))


def metrics(items):
    tp = fp = tn = fn = 0
    errors = []
    dist = collections.Counter()
    for label, kind, text in items:
        if kind == "qr":
            if text.lower().startswith("upi://pay"):
                pred = True
                r_val = "High"
            elif text.lower().startswith(("http://", "https://", "www.")):
                r = pipeline.analyze_link(text, use_external=False)
                pred = LV[r.risk.value] >= need
                r_val = r.risk.value
            else:
                pred = False
                r_val = "Low"
        elif kind == "link":
            r = pipeline.analyze_link(text, use_external=False)
            pred = LV[r.risk.value] >= need
            r_val = r.risk.value
        else:
            r = pipeline.analyze_text(text, use_external=False)
            pred = LV[r.risk.value] >= need
            r_val = r.risk.value
        dist[(label, r_val)] += 1
        if label == "scam" and pred: tp += 1
        elif label == "scam": fn += 1; errors.append(("MISSED (FN)", kind, r_val, text))
        elif pred: fp += 1; errors.append(("FALSE ALARM (FP)", kind, r_val, text))
        else: tn += 1
    return tp, fp, tn, fn, errors, dist


def report(name, items):
    tp, fp, tn, fn, errors, dist = metrics(items)
    div = lambda a, b: f"{a / b:.3f}" if b else "n/a"
    print(f"\n=== {name}: n={len(items)} (scam={tp+fn}, genuine={fp+tn}) threshold>={args.threshold} ===")
    print("Confusion matrix (rows = truth, cols = predicted)")
    print(f"              pred_flag  pred_not_flag\n  scam        {tp:>8}  {fn:>12}\n  genuine     {fp:>8}  {tn:>12}")
    print(f"precision={div(tp, tp+fp)}  recall={div(tp, tp+fn)}  false_positive_rate={div(fp, fp+tn)}  accuracy={div(tp+tn, len(items))}")
    print("Risk distribution:", {f"{l}/{r}": n for (l, r), n in sorted(dist.items())})
    return errors


errs = report("ALL", rows)
errs += report("TEXT", [r for r in rows if r[1] == "text"])
errs += report("LINK", [r for r in rows if r[1] == "link"])
errs += report("QR", [r for r in rows if r[1] == "qr"])
errs += report("CALL", [r for r in rows if r[1] == "call"])
if args.show_errors:
    print("\n--- Errors (ALL set) ---")
    tp, fp, tn, fn, errors, _ = metrics(rows)
    for kind_err, k, risk, text in errors:
        print(f"[{kind_err}] ({k}, got {risk}) {text[:110]}")
print("\nNOTE: dataset is synthetic and author-written; numbers show regressions, NOT real-world accuracy.")

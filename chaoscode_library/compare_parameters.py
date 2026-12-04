import argparse,csv
from pathlib import Path
from logistic_map import LogisticMap
from analysis import summarize,correlation
def main():
    p=argparse.ArgumentParser(); p.add_argument("--r-values",default="3.57,3.7,3.8,3.9,3.95,3.99,4.0")
    p.add_argument("--x0",type=float,default=.3141592653589793); p.add_argument("--burn-in",type=int,default=1000)
    p.add_argument("--count",type=int,default=10000); p.add_argument("--out",default="experiments/parameter_comparison.csv")
    a=p.parse_args(); rs=[float(x) for x in a.r_values.split(",")]; seq={}; rows=[]
    for r in rs:
        v=LogisticMap(a.x0,r,a.burn_in).values(a.count); b="".join("1" if x>=.5 else "0" for x in v)
        seq[r]=v; rows.append({"r":r,"x0":a.x0,"burn_in":a.burn_in,**summarize(v,b)})
    for row in rows:
        vals=[abs(correlation(seq[row["r"]],seq[other])) for other in rs if other!=row["r"]]
        row["max_abs_cross_correlation_vs_other_r"]=max(vals,default=None)
    dest=Path(a.out); dest.parent.mkdir(parents=True,exist_ok=True)
    with open(dest,"w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print("Wrote",dest)
if __name__=="__main__": main()

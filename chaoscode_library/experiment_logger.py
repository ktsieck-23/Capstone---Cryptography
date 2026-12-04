import argparse,csv,json,uuid
from pathlib import Path
from datetime import datetime,timezone
from logistic_map import LogisticMap
from analysis import histogram,summarize
def write(path,rows,fields):
    with open(path,"w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--x0",type=float,default=.3141592653589793); p.add_argument("--r",type=float,default=3.99)
    p.add_argument("--burn-in",type=int,default=100); p.add_argument("--count",type=int,default=10000)
    p.add_argument("--bins",type=int,default=30); p.add_argument("--out",default="experiments")
    p.add_argument("--sensitivity",action="store_true"); p.add_argument("--delta",type=float,default=1e-12)
    p.add_argument("--steps",type=int,default=100); a=p.parse_args()
    out=Path(a.out); out.mkdir(parents=True,exist_ok=True)
    if a.sensitivity:
        x,y=a.x0,a.x0+a.delta; rows=[]
        if not (0<x<1 and 0<y<1 and 0<a.r<=4): raise ValueError("invalid x0/delta/r")
        for i in range(1,a.steps+1):
            x=a.r*x*(1-x); y=a.r*y*(1-y)
            rows.append({"step":i,"x_a":repr(x),"x_b":repr(y),"absolute_difference":repr(abs(x-y))})
        write(out/"sensitivity.csv",rows,["step","x_a","x_b","absolute_difference"])
        print("Wrote",out/"sensitivity.csv"); return
    g=LogisticMap(a.x0,a.r,a.burn_in); values=g.values(a.count); bits="".join("1" if x>=.5 else "0" for x in values)
    eid="EXP-"+uuid.uuid4().hex[:10].upper(); summary=summarize(values,bits)
    meta={"experiment_id":eid,"timestamp_utc":datetime.now(timezone.utc).isoformat(),
          "x0":a.x0,"r":a.r,"burn_in":a.burn_in,"count":a.count,"arithmetic":"Python float",
          "bit_rule":"1 if x >= 0.5 else 0","summary":summary,
          "warning":"Research diagnostics only; not a cryptographic security assessment."}
    write(out/f"{eid}_values.csv",[{"experiment_id":eid,"iteration":i+1,"value":repr(x),"bit":bits[i]} for i,x in enumerate(values)],
          ["experiment_id","iteration","value","bit"])
    write(out/f"{eid}_histogram.csv",[{"experiment_id":eid,**row} for row in histogram(values,a.bins)],
          ["experiment_id","bin_start","bin_end","count"])
    (out/f"{eid}_summary.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
    try:
        import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
        plt.figure(figsize=(8,4.5)); plt.hist(values,bins=a.bins); plt.xlabel("Output value"); plt.ylabel("Frequency")
        plt.title(f"Logistic-map histogram: r={a.r}"); plt.tight_layout(); plt.savefig(out/f"{eid}_histogram.png",dpi=150); plt.close()
    except ImportError: print("Optional histogram PNG skipped; install matplotlib.")
    print("Experiment",eid); print(json.dumps(summary,indent=2)); print("Files saved to",out)
if __name__=="__main__": main()

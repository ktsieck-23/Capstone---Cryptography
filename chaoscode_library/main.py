"""Convenient project command dispatcher."""
import argparse,subprocess,sys
def main():
    p=argparse.ArgumentParser(); s=p.add_subparsers(dest="cmd",required=True)
    for name in ("experiment","compare","sensitivity"): s.add_parser(name)
    a,rest=p.parse_known_args()
    script={"experiment":"experiment_logger.py","compare":"compare_parameters.py","sensitivity":"experiment_logger.py"}[a.cmd]
    if a.cmd=="sensitivity": rest=["--sensitivity"]+rest
    subprocess.run([sys.executable,script,*rest],check=True)
if __name__=="__main__": main()

"""i just had to break it all bro"""
import math
class LogisticMap:
    def __init__(self, x0=0.3141592653589793, r=3.99, burn_in=100):
        if not math.isfinite(x0) or not 0 < x0 < 1: raise ValueError("x0 must be in (0,1)")
        if not math.isfinite(r) or not 0 < r <= 4: raise ValueError("r must be in (0,4]")
        if not isinstance(burn_in,int) or burn_in < 0: raise ValueError("burn_in must be >= 0")
        self.x0,self.r,self.burn_in=float(x0),float(r),burn_in
    def values(self,count):
        if not isinstance(count,int) or count < 0: raise ValueError("count must be >= 0")
        x=self.x0
        for _ in range(self.burn_in): x=self.r*x*(1-x)
        out=[]
        for _ in range(count):
            x=self.r*x*(1-x); out.append(x)
        return out
    def bits(self,count):
        return "".join("1" if x>=.5 else "0" for x in self.values(count))

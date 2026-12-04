
import math, statistics
def histogram(values,bins=30):
    if not values: return []
    lo,hi=min(values),max(values)
    if lo==hi: return [{"bin_start":lo,"bin_end":hi,"count":len(values)}]
    width=(hi-lo)/bins; counts=[0]*bins
    for x in values: counts[min(int((x-lo)/width),bins-1)]+=1
    return [{"bin_start":lo+i*width,"bin_end":lo+(i+1)*width,"count":n} for i,n in enumerate(counts)]
def repetition(values):
    seen={}; first=None
    for i,x in enumerate(values):
        if x in seen and first is None:
            first={"first_index":seen[x]+1,"repeat_index":i+1,"value":repr(x),"gap":i-seen[x]}
        else: seen.setdefault(x,i)
    return {"unique_values":len(seen),"duplicate_occurrences":len(values)-len(seen),"first_duplicate":first}
def autocorrelation(values,lag=1):
    if lag<1 or lag>=len(values): return None
    mean=sum(values)/len(values); den=sum((x-mean)**2 for x in values)
    return sum((a-mean)*(b-mean) for a,b in zip(values[:-lag],values[lag:]))/den if den else None
def correlation(a,b):
    if len(a)!=len(b) or len(a)<2: return None
    ma,mb=sum(a)/len(a),sum(b)/len(b)
    da=[x-ma for x in a]; db=[x-mb for x in b]
    d=math.sqrt(sum(x*x for x in da)*sum(x*x for x in db))
    return sum(x*y for x,y in zip(da,db))/d if d else None
def bit_stats(bits):
    n=len(bits); z=bits.count("0"); o=bits.count("1")
    runs=0 if not bits else 1+sum(bits[i]!=bits[i-1] for i in range(1,n))
    longest=max((len(s) for s in __import__("re").findall(r"0+|1+",bits)),default=0)
    return {"bit_count":n,"zeros":z,"ones":o,"zero_fraction":z/n if n else None,
            "one_fraction":o/n if n else None,"runs":runs,"longest_run":longest}
def summarize(v,b):
    return {"count":len(v),"minimum":min(v) if v else None,"maximum":max(v) if v else None,
            "mean":sum(v)/len(v) if v else None,"std_dev":statistics.pstdev(v) if v else None,
            "lag1_autocorrelation":autocorrelation(v,1),"lag2_autocorrelation":autocorrelation(v,2),
            **repetition(v),**bit_stats(b)}

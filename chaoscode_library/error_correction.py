"""Hamming SEC: single-error correction, not encryption (AS WE HAVE LEARNED)"""
def power2(n): return n>0 and (n&(n-1))==0
def parity_count(m):
    r=0
    while 2**r < m+r+1: r+=1
    return r
def encode(data):
    if not data or any(c not in "01" for c in data): raise ValueError("binary data required")
    r=parity_count(len(data)); n=len(data)+r; c=["0"]*(n+1); k=0
    for p in range(1,n+1):
        if not power2(p): c[p]=data[k]; k+=1
    for p in (2**i for i in range(r)):
        v=0
        for j in range(1,n+1):
            if j&p and j!=p: v ^= int(c[j])
        c[p]=str(v)
    return "".join(c[1:])
def syndrome(bits):
    if not bits or any(c not in "01" for c in bits): raise ValueError("binary codeword required")
    n=len(bits); c=["0"]+list(bits); result=0; p=1
    while p<=n:
        v=0
        for j in range(1,n+1):
            if j&p: v ^= int(c[j])
        if v: result |= p
        p <<= 1
    return result
def correct(bits):
    pos=syndrome(bits)
    if pos==0: return bits,None
    if pos>len(bits): raise ValueError("syndrome outside codeword")
    c=list(bits); c[pos-1]="1" if c[pos-1]=="0" else "0"
    return "".join(c),pos
def decode(bits):
    fixed,pos=correct(bits)
    data="".join(b for i,b in enumerate(fixed,1) if not power2(i))
    return data,fixed,pos
def flip_bit(bits,pos):
    if not 1<=pos<=len(bits): raise ValueError("position out of range")
    c=list(bits); c[pos-1]="1" if c[pos-1]=="0" else "0"
    return "".join(c)

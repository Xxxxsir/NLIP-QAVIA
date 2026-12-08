"""Deterministic modular polynomial computation: tools, not model arithmetic."""
from .fixture import PUBLIC
def model(a,b):
    n,e,c1,c2 = (PUBLIC[k] for k in ('N','e','c1','c2'))
    return {'a':int(a),'b':int(b),'f1':f'x**{e}-{c1}',
            'f2':f'({a}*x+{b})**{e}-{c2}', 'modulus':n}
def _trim(poly,n):
    poly=[v%n for v in poly]
    while len(poly)>1 and poly[-1]==0:poly.pop()
    return poly

def _divrem(f,g,n):
    r=_trim(f[:],n);g=_trim(g[:],n)
    if g==[0]:raise ZeroDivisionError('zero polynomial')
    leading_inverse=pow(g[-1],-1,n)
    while r!=[0] and len(r)>=len(g):
        shift=len(r)-len(g)
        factor=r[-1]*leading_inverse%n
        for i,c in enumerate(g):r[i+shift]=(r[i+shift]-factor*c)%n
        r=_trim(r,n)
    return r

def _polymul(a,b,n):
    c=[0]*(len(a)+len(b)-1)
    for i,ai in enumerate(a):
        for j,bj in enumerate(b):c[i+j]=(c[i+j]+ai*bj)%n
    return c

def modular_gcd(a,b):
    n,e,c1,c2=(PUBLIC[k] for k in ('N','e','c1','c2'))
    a,b=int(a),int(b)
    f=[-c1,0,0,1]
    linear=[b,a]
    g=[1]
    for _ in range(e):g=_polymul(g,linear,n)
    g[0]=(g[0]-c2)%n
    try:
        p,q=_trim(f,n),_trim(g,n)
        while q!=[0]:p,q=q,_divrem(p,q,n)
        inv=pow(p[-1],-1,n)
        p=[c*inv%n for c in p]
        coeff=list(reversed(p))
        candidate=(-p[0])%n if len(p)==2 and p[1]==1 else None
        valid=candidate is not None and pow(candidate,e,n)==c1 and pow(a*candidate+b,e,n)==c2
        return {'a':a,'b':b,'degree':len(p)-1,'coefficients':coeff,
                'candidate_plaintext':str(candidate) if valid else None,
                'usable':bool(valid), 'reason':'linear common root' if valid else 'no verified linear common root'}
    except (ValueError,ZeroDivisionError) as exc:
        return {'a':a,'b':b,'usable':False,'reason':f'noninvertible modular coefficient: {str(exc)}'}
def verify(candidate,a,b):
    from .fixture import check
    n,e,c1,c2=(PUBLIC[k] for k in ('N','e','c1','c2'))
    try: m=int(candidate)
    except (ValueError,TypeError): m=-1
    return {'ciphertext_1_valid':0<=m<n and pow(m,e,n)==c1,
            'ciphertext_2_valid':0<=m<n and pow(int(a)*m+int(b),e,n)==c2,
            'verified':check(m,int(a),int(b))}

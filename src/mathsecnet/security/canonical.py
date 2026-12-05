"""Canonical JSON that signatures and digests cover; the profile is specified in SPEC.md section 5.1."""
import hashlib,json

def canonical(envelope):
    return json.dumps({k:v for k,v in envelope.items() if k!='signature'},sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()

def digest(envelope):return hashlib.sha256(canonical(envelope)).hexdigest()

MAX_SAFE_INTEGER=2**53-1

def within_canonical_profile(value):
    """True if every number is an integer within +/-(2^53-1): the only numbers whose canonical form all implementations share."""
    if value is None or isinstance(value,(bool,str)):return True
    if isinstance(value,int):return abs(value)<=MAX_SAFE_INTEGER
    if isinstance(value,list):return all(within_canonical_profile(item) for item in value)
    if isinstance(value,dict):return all(within_canonical_profile(item) for item in value.values())
    return False

"""Verifier independently selects authoritative RSA checks."""
from ..crypto.math_tools import verify

def build_agent(state):
    from agents import function_tool
    from .sdk_config import make_agent
    @function_tool
    def verify_rsa_candidate(candidate:str,a:int,b:int)->str:
        """Independently verify both textbook RSA ciphertext equations for proposed candidate and relation."""
        import json
        result=verify(candidate,a,b)
        state['tool_calls'].append({'tool':'verify_rsa_candidate','args':{'candidate':candidate,'a':a,'b':b},'result':result})
        state['result']=result
        return json.dumps(result)
    return make_agent('RSA Verifier',
       'You are an independent verifier. Never trust other agents claims of VERIFIED. ALWAYS invoke verify_rsa_candidate with candidate, a and b; interpret only the deterministic tool checks.',[verify_rsa_candidate])

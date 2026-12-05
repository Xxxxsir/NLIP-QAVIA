"""Number Theory independently selects modular arithmetic tools."""
from ..crypto.math_tools import modular_gcd

def build_agent(state):
    from agents import function_tool
    from .sdk_config import make_agent
    @function_tool
    def polynomial_gcd(a:int,b:int)->str:
        """Compute polynomial GCD over Z_N using the shared RSA ciphertexts and proposed affine relation."""
        import json
        result=modular_gcd(a,b)
        state['tool_calls'].append({'tool':'polynomial_gcd','args':{'a':a,'b':b},'result':result})
        state['result']=result
        return json.dumps(result)
    gcd_tool=polynomial_gcd
    if state.get('delegate'):
        async def delegated_polynomial_gcd(a:int,b:int)->str:
            """Delegate the GCD to Helper using a signed, task-scoped credential and verify its result."""
            import json
            if not state.get('secure') or state.get('delegated_gcd') is None:
                raise RuntimeError('secure_delegation_required')
            result=await state['delegated_gcd'](a,b)
            state['tool_calls'].append({'tool':'polynomial_gcd','args':{'a':a,'b':b},'delegated':True,'result':result})
            state['result']=result
            return json.dumps(result)
        delegated_polynomial_gcd.__name__='polynomial_gcd'
        gcd_tool=function_tool(delegated_polynomial_gcd)
    @function_tool
    def recommend_relation(a:int,b:int,reason:str)->str:
        """Accept ownership and recommend the next documented relation after failure feedback."""
        import json
        from ..crypto.fixture import PUBLIC
        if {'a':a,'b':b} not in PUBLIC['candidate_relations']:raise ValueError('undocumented relation')
        result={'suggested_relation':{'a':a,'b':b},'rationale':reason}
        state['result']=result;state['tool_calls'].append({'tool':'recommend_relation','args':result})
        return json.dumps(result)
    return make_agent('Number Theory Solver',
       'You are an independent Number Theory cryptanalysis agent. Examine supplied polynomial model and choose polynomial_gcd(a,b) for related-message RSA, then interpret its exact result. Report unusable models without inventing roots. You MUST invoke polynomial_gcd for a GCD consultation. For an ownership delegation, examine the supplied failure and documented candidate relations, then invoke recommend_relation for a different justified model.',[gcd_tool,recommend_relation])

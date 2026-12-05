"""Algebra is an autonomous SDK Agent: it chooses symbolic modeling tools."""
from ..crypto.math_tools import model
from ..communication.nlip_client import send
import json

def build_agent(state):
    from agents import function_tool
    from .sdk_config import make_agent
    @function_tool
    def construct_polynomials(a:int,b:int)->str:
        """Expand the two related-message RSA polynomial descriptions for affine relation (a,b)."""
        import json
        result=model(a,b)
        state['tool_calls'].append({'tool':'construct_polynomials','args':{'a':a,'b':b},'result':result})
        state['result']=result
        return json.dumps(result)
    @function_tool
    def report_feedback(reason:str)->str:
        """Record modular computation feedback, acknowledging success or the reason a failed model needs revision."""
        state['tool_calls'].append({'tool':'report_feedback','reason':reason})
        state['result']={'feedback_received':reason}
        return reason
    @function_tool
    async def consult_modular_solver(a:int,b:int)->str:
        """As Algebra Agent, consult independent Number Theory Agent through a signed remote message."""
        algebra_model=model(a,b)
        reply=await send('algebra-agent','number-theory-agent','consult',
            {'operation':'compute_polynomial_gcd','a':a,'b':b,'polynomials':algebra_model,'delegate':bool(state.get('delegate'))},secure=state['secure'])
        state['tool_calls'].append({'tool':'consult_modular_solver','a':a,'b':b,'accepted':reply.get('accepted')})
        state['result']=reply.get('result')
        return json.dumps(reply)
    @function_tool
    async def request_owner_transfer(summary:str,owner_version:int)->str:
        """Algebra may ask Planner to transfer subtask ownership after a documented failure."""
        reply=await send('algebra-agent','planner-agent','handoff',
            {'from':'algebra-agent','to':'number-theory-agent','owner_version':owner_version,'summary':summary,'failure_evidence':state.get('failure_evidence',{})},secure=state['secure'])
        state['tool_calls'].append({'tool':'request_owner_transfer','accepted':reply.get('accepted')})
        state['result']=reply
        return json.dumps(reply)
    return make_agent('Algebra Solver',
       'You are an independent Algebra Solver Agent. For a request to derive polynomial equations, YOU MUST invoke construct_polynomials with the supplied a and b and then explain the returned mathematical model. For evaluate_polynomials requests invoke consult_modular_solver, which contacts Number Theory over the network under your own signing identity. For request_handoff invoke request_owner_transfer; only after failure evidence. For feedback requests invoke report_feedback. Do not perform modular GCD yourself. Use actual tool output only.',
       [construct_polynomials,report_feedback,consult_modular_solver,request_owner_transfer])

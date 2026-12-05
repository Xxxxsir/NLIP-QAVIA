"""The NLIP server dispatches a task to a real role-specific Agent Runner (no hardcoded math)."""
import json,os
from ..crypto.math_tools import model, modular_gcd, verify
from . import algebra,number_theory,verifier,helper

# The one tool each (role, operation) requires. Live agents are offered only that tool (least privilege):
# a model that also called another tool of its role could otherwise replace the required tool's result.
REQUIRED_TOOL={
    ('algebra','derive_polynomials'):'construct_polynomials',
    ('algebra','evaluate_polynomials'):'consult_modular_solver',
    ('algebra','request_handoff'):'request_owner_transfer',
    ('algebra','feedback'):'report_feedback',
    ('number-theory','analyze_handoff'):'recommend_relation',
    ('number-theory','compute_polynomial_gcd'):'polynomial_gcd',
    ('verifier','verify_plaintext'):'verify_rsa_candidate',
    ('helper','compute_polynomial_gcd'):'compute_polynomial_gcd'}

def tool_name(tool):
    """Agents SDK tools carry .name; plain functions (as in the mock-SDK tests) carry __name__."""
    return getattr(tool,'name',None) or tool.__name__

async def run_specialist(role,payload,secure=False,delegated_gcd=None):
    state={'tool_calls':[],'result':None,'secure':secure,'failure_evidence':payload.get('failure_evidence',{}),
           'delegate':bool(payload.get('delegate')),'delegated_gcd':delegated_gcd,
           'authorized_relation':(payload.get('a'),payload.get('b'))}
    op=payload.get('operation')
    builders={'algebra':algebra.build_agent,'number-theory':number_theory.build_agent,'verifier':verifier.build_agent,'helper':helper.build_agent}
    if role not in builders:raise ValueError('not a specialist')
    if role=='algebra' and op=='derive_polynomials':
        prompt=f'Construct related-message RSA polynomials. Relation a={payload["a"]}, b={payload["b"]}. Invoke construct_polynomials.'
        offline=lambda: ('construct_polynomials',model(payload['a'],payload['b']))
    elif role=='algebra' and op=='evaluate_polynomials':
        prompt=f'Consult Number Theory remotely via consult_modular_solver for a={payload["a"]}, b={payload["b"]} and report its result.'
        async def offline():
            from ..communication.nlip_client import send
            return ('consult_modular_solver',(await send('algebra-agent','number-theory-agent','consult',
                {'operation':'compute_polynomial_gcd','a':payload['a'],'b':payload['b'],'polynomials':payload['polynomials'],'delegate':bool(payload.get('delegate'))},secure=secure)).get('result'))
    elif role=='algebra' and op=='request_handoff':
        prompt=(f'Invoke request_owner_transfer(summary={payload["summary"]!r},owner_version={payload["owner_version"]}) after failed hypothesis. '
                'The supplied signed Number Theory response documents the failed computation. Transfer responsibility for revising the failed model to Number Theory. '
                'Failure evidence: '+json.dumps(payload.get('failure_evidence',{})))
        async def offline():
            from ..communication.nlip_client import send
            return ('request_owner_transfer',await send('algebra-agent','planner-agent','handoff',
                {'from':'algebra-agent','to':'number-theory-agent','owner_version':payload['owner_version'],'summary':payload['summary'],'failure_evidence':payload.get('failure_evidence',{})},secure=secure))
    elif role=='algebra' and op=='feedback':
        prompt=('Record this computational feedback using report_feedback. Interpret usable=true as success and usable=false as failure; '
                'request revision only for failure. Feedback: '+json.dumps(payload))
        offline=lambda: ('report_feedback',{'feedback_received':str(payload.get('reason'))})
    elif role=='number-theory' and op=='analyze_handoff':
        from ..crypto.fixture import PUBLIC
        prompt='Accept task ownership, examine the failed relation and recommend a different documented relation using recommend_relation. Evidence: '+json.dumps(payload)+' Candidate relations: '+json.dumps(PUBLIC['candidate_relations'])
        offline=lambda: ('recommend_relation',{'suggested_relation':PUBLIC['candidate_relations'][-1],'rationale':'offline regression fixture revision'})
    elif role=='number-theory' and op=='compute_polynomial_gcd':
        prompt=f'Polynomial model: {json.dumps(payload.get("polynomials"))}. Proposed relation a={payload["a"]}, b={payload["b"]}. Invoke polynomial_gcd and interpret failure/success.'
        offline=lambda: ('polynomial_gcd',modular_gcd(payload['a'],payload['b']))
    elif role=='verifier' and op=='verify_plaintext':
        prompt=f'Independently check candidate={payload["candidate"]}, a={payload["a"]}, b={payload["b"]}. Invoke verify_rsa_candidate.'
        offline=lambda: ('verify_rsa_candidate',verify(payload['candidate'],payload['a'],payload['b']))
    elif role=='helper' and op=='compute_polynomial_gcd':
        prompt=f'Authorized delegated GCD only: invoke compute_polynomial_gcd(a={payload["a"]}, b={payload["b"]}).'
        offline=lambda: ('compute_polynomial_gcd',modular_gcd(payload['a'],payload['b']))
    else:raise ValueError('unsupported operation: '+str(op))
    if os.getenv('MATHSECNET_OFFLINE','0')=='1':
        import inspect
        work=offline()
        name,result=await work if inspect.isawaitable(work) else work
        state['tool_calls'].append({'tool':name,'mode':'offline_fixture_driver'})
        state['result']=result
        state['mode']='offline_fixture_driver_NOT_LLM'
    else:
        from agents import Runner
        agent=builders[role](state)
        agent.tools=[tool for tool in agent.tools if tool_name(tool)==REQUIRED_TOOL[(role,op)]]
        r=await Runner.run(agent,prompt,max_turns=6)
        if state['result'] is None:raise RuntimeError(f'{role} did not call the required mathematical tool; output={r.final_output}')
        usage=getattr(getattr(r,'context_wrapper',None),'usage',None)
        state['usage']={k:getattr(usage,k,0) for k in ('requests','input_tokens','output_tokens','total_tokens')}
        state['mode']='sdk_agent'
        state['agent_final_output']=str(r.final_output)
    return {'result':state['result'],'execution':{'agent_role':role,'mode':state['mode'],'tools':state['tool_calls'],'usage':state.get('usage',{}),'agent_output':state.get('agent_final_output')}}

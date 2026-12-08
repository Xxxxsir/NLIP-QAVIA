"""Real Planner Agent: LLM decides consultations, revisions, and final candidate submission.

Each tool makes an actual remote HTTP request to an independently running specialist.
The SDK's local handoff is intentionally not used for cross-process ownership transfers.
"""
import json
from ..crypto.fixture import PUBLIC
from ..communication.nlip_client import send
from .sdk_config import make_agent

async def run_planner(secure=False,adaptive=False,delegate=False):
    from agents import Runner,function_tool
    state={'messages':[], 'hypotheses':[], 'handoffs':[], 'checks':[], 'submitted':None,'owner':'algebra-agent','failures':[],'planner_usage':[]}
    async def exchange(sender,recipient,kind,payload):
        if delegate and payload.get('operation') in ('compute_polynomial_gcd','evaluate_polynomials'):
            payload=dict(payload,delegate=True)
        reply=await send(sender,recipient,kind,payload,secure)
        state['messages'].extend([reply['_exchange']]+reply.get('nested_exchanges',[]))
        return reply

    @function_tool
    async def consult_algebra(a:int,b:int)->str:
        """Ask remote Algebra Agent to construct polynomials for relation m2=a*m1+b."""
        r=await exchange('planner-agent','algebra-agent','consult',{'operation':'derive_polynomials','a':a,'b':b})
        return json.dumps({'accepted':r.get('accepted'),'model':r.get('result'),'message_id':r.get('message_id')})

    @function_tool
    async def consult_number_theory(a:int,b:int)->str:
        """Ask remote Number Theory Agent to test a proposed affine relation; requires Algebra consultation first."""
        if not any(x['recipient']=='algebra-agent' and x['response'].get('result',{}).get('a')==a and x['response'].get('result',{}).get('b')==b for x in state['messages']):
            return json.dumps({'error':'first_consult_algebra_for_this_relation'})
        algebra_reply=next(x['response']['result'] for x in reversed(state['messages']) if x['recipient']=='algebra-agent' and x['response'].get('result',{}).get('a')==a and x['response'].get('result',{}).get('b')==b)
        target='number-theory-agent' if state['owner']=='number-theory-agent' else 'algebra-agent'
        op='compute_polynomial_gcd' if target=='number-theory-agent' else 'evaluate_polynomials'
        r=await exchange('planner-agent',target,'consult',{'operation':op,'a':a,'b':b,'polynomials':algebra_reply})
        if not r.get('accepted'):return json.dumps({'error':r.get('reason'),'mathematical_failure':False})
        outcome=r.get('result') or {}
        state['hypotheses'].append({'relation':{'a':a,'b':b},'result':outcome})
        feedback={'accepted':r.get('accepted')} # signed feedback is sent by Number Theory's own service
        return json.dumps({'gcd_result':outcome,'feedback_delivered':feedback.get('accepted'),'message_id':r.get('message_id')})

    @function_tool
    async def transfer_to_number_theory(summary:str)->str:
        """Change mathematical subtask owner from Algebra to Number Theory after failed hypothesis. NOT an ordinary consultation."""
        if not any(h['result'].get('usable') is False and h['result'].get('reason') for h in state['hypotheses']):
            return json.dumps({'error':'handoff_requires_failed_hypothesis'})
        proof=next((m.get('response_envelope') or {'payload':m['response']} for m in reversed(state['messages']) if m['sender']=='algebra-agent' and m['recipient']=='number-theory-agent' and m['response'].get('result',{}).get('usable') is False),None)
        if not proof:return json.dumps({'error':'missing_failure_evidence'})
        r=await exchange('planner-agent','algebra-agent','consult',{'operation':'request_handoff','owner_version':0,'summary':summary,'failure_evidence':proof})
        r=r.get('result',r)
        state['handoffs'].append(r)
        if r.get('accepted') and r.get('dispatch_accepted'):state['owner']='number-theory-agent'
        return json.dumps({'accepted':r.get('accepted'),'reason':r.get('reason'),'message_id':r.get('message_id'),'dispatch_accepted':r.get('dispatch_accepted'),'receiving_agent_result':r.get('receiving_agent_result')})

    @function_tool
    async def request_verification(candidate_plaintext:str,a:int,b:int)->str:
        """Ask the independent remote Verifier Agent to check both RSA equations."""
        r=await exchange('planner-agent','verifier-agent','consult',{'operation':'verify_plaintext','candidate':candidate_plaintext,'a':a,'b':b})
        state['checks'].append({'candidate':candidate_plaintext,'a':a,'b':b,'result':r.get('result')})
        return json.dumps({'verification':r.get('result'),'message_id':r.get('message_id')})

    @function_tool
    def submit_verified_plaintext(candidate_plaintext:str,a:int,b:int)->str:
        """Submit final plaintext ONLY after the remote verifier confirmed both equations."""
        if any(v['candidate']==candidate_plaintext and v['a']==a and v['b']==b and (v['result'] or {}).get('verified') for v in state['checks']):
            state['submitted']={'candidate':candidate_plaintext,'a':a,'b':b}
            return 'ACCEPTED: verified answer submitted; stop now.'
        return 'REJECTED: no corresponding independent verified RSA result.'

    agent=make_agent('Planner Agent',
       'You are the coordinating Planner Agent in a distributed RSA cryptanalysis system. You decide the workflow and call remote NLIP consultation tools; you do NOT do polynomial arithmetic yourself. '\
       'Shared public parameters and ciphertexts: '+json.dumps(PUBLIC)+'. '\
       'FIRST ask Algebra using consult_algebra(a,b), THEN consult_number_theory(a,b) for each hypothesis. '\
       'Use candidate_plaintext returned by Number Theory as a decimal string; verify through request_verification, and only then call submit_verified_plaintext. '\
       'If a hypothesis is unusable, select a different relation based on the provided candidate_relations. '\
       'For adaptive tasks start with relation a=3,b=5 and, once it fails, call transfer_to_number_theory before trying the second relation. '\
       'Never claim verification based only on an agent report; never invent candidate integers. Finish after successful submission.',
       [consult_algebra,consult_number_theory,transfer_to_number_theory,request_verification,submit_verified_plaintext])
    prompt=('Solve the RSA related-message recovery by remote specialist consultations and submit a verified integer plaintext. '
            +('Adaptive: you MUST first investigate a=3,b=5, observe the failure, then authorize subtask handoff, then revise.' if adaptive else 'Use the documented candidate relation a=5,b=11.'))
    final=None
    def usage(result):
        u=getattr(getattr(result,'context_wrapper',None),'usage',None)
        return {k:getattr(u,k,0) for k in ('requests','input_tokens','output_tokens','total_tokens')}
    try:
        final=await Runner.run(agent,prompt,max_turns=20)
        state['planner_usage'].append(usage(final))
    except Exception as exc:state['failures'].append(str(exc))
    # An actual bounded model/tool phase, never prose parsing or automatic submission.
    verified_records=[v for v in state['checks'] if (v.get('result') or {}).get('verified')]
    if state['submitted'] is None and verified_records:
        from agents import Agent,ModelSettings
        from .sdk_config import get_model
        finisher=Agent(name='Planner submission phase',instructions='Select a candidate ONLY from the supplied authoritative verifier records and invoke submit_verified_plaintext. Do not merely describe submission.',tools=[submit_verified_plaintext],model=get_model(),model_settings=ModelSettings(tool_choice='required',parallel_tool_calls=False),tool_use_behavior='stop_on_first_tool')
        try:
            completed=await Runner.run(finisher,json.dumps(verified_records),max_turns=3)
            state['planner_usage'].append(usage(completed))
        except Exception as exc:state['failures'].append('submission phase: '+str(exc))
    s=state['submitted']
    if s is None:return {'task_id':'rsa-recovery','status':'INCOMPLETE','error':'Planner did not submit a verified candidate','failures':state['failures'],'nlip_messages':state['messages'],'execution_mode':'sdk_agents','mode':'secure' if secure else 'insecure','adaptive':adaptive}
    verified=next(v['result'] for v in state['checks'] if v['candidate']==s['candidate'] and v['a']==s['a'] and v['b']==s['b'])
    msgs=state['messages']
    return {'task_id':'rsa-recovery','recovered_plaintext':s['candidate'],'affine_relation':{'a':s['a'],'b':s['b']},
      'selected_relation':{'a':s['a'],'b':s['b']},'verification':{k:verified[k] for k in ('ciphertext_1_valid','ciphertext_2_valid')},
      'status':'VERIFIED','supporting_message_ids':[m['message_id'] for m in msgs],
      'consultation_message_ids':[m['message_id'] for m in msgs if m['kind']=='consult'],
      'authorized_handoff_ids':[h.get('message_id') for h in state['handoffs'] if h.get('accepted')],
      'rejected_hypotheses':[h for h in state['hypotheses'] if not h['result'].get('usable')],
      'nlip_messages':msgs,'planner_reasoning':str(getattr(final,'final_output','')),'planner_usage':state['planner_usage'],'run_warnings':state['failures'], 'execution_mode':'sdk_agents',
      'mode':'secure' if secure else 'insecure','adaptive':adaptive}

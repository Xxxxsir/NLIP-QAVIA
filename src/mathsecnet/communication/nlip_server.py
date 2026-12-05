"""Independent role service, authenticated transport, and task-owner dispatch."""
import asyncio,os,time,hmac
import httpx
from fastapi import FastAPI,Request,HTTPException
from ..agents.specialist_runtime import run_specialist
from ..security.identity import AGENTS,registry,identity_center_public_key
from ..security.key_lifecycle import KEY_STATUS_REFRESH_SECONDS,validate_key_status
from ..security.verify import admit_secure_request,validate_nlip_envelope
from ..security.policy import authorize_message,authorize_delegated_message
from ..security.delegation import issue_delegation,validate_delegation,OPERATION
from ..security.ticket import authenticated_sender_role
from ..schema_registry import MESSAGE_SCHEMA_ID
from ..security.canonical import digest
from .handoff import authorize_handoff
from .nlip_client import send,send_raw,make_envelope,request_service_ticket,fetch_key_status,TRACE
from .nlip_wire import RESULT_SCHEMA_ID,is_nlip_message,unwrap_structured_content,wrap_in_nlip
from ..agents.budget import RUN_ID,stats

def app_for(agent_id,secure=False,dynamic_role=None):

    app=FastAPI(title='MathSecNet '+agent_id)
    # A runtime-joined agent is absent from the static table; its role is the one the operator registered.
    role=AGENTS[agent_id] if agent_id in AGENTS else dynamic_role
    seen=set()
    reg=registry()
    lock=asyncio.Lock()
    pending_delegations={}
    helper_credentials=set()
    # Latest identity-center key-status list: which runtime key epochs are current and which agents are revoked.
    key_status={'agent_statuses':{},'serial':-1,'checked_at':None}

    state={'owner':'algebra-agent','version':0,'handoff_ids':set(),'trusted_candidate':None};audit=[]
    @app.get('/health')
    async def health():return {'agent':agent_id,'role':role,'secure':secure,'ok':True,'offline':os.getenv('MATHSECNET_OFFLINE')=='1'}
    @app.post('/solve')
    async def solve(request:Request):
        if role!='planner':raise HTTPException(400,'only_planner_can_solve')
        if os.getenv('MATHSECNET_OFFLINE')=='1':raise HTTPException(400,'offline_driver_must_use_cli')
        from ..agents.planner import run_planner
        data=await request.json()
        delegated=bool(data.get('delegate'))
        if delegated and not secure:raise HTTPException(400,'secure_delegation_required')
        token=RUN_ID.set(data['run_id'])
        try:
            answer=await run_planner(secure,bool(data.get('adaptive')),delegated)
            answer.update(run_id=data['run_id'],model_budget=stats(data['run_id']),delegation_enabled=delegated)
            if delegated:
                computations=[m for m in answer.get('nlip_messages',[]) if m['recipient']=='helper-agent' and m.get('accepted')]
                answer['delegated_computation_ids']=[m['message_id'] for m in computations]
                if answer.get('status')=='VERIFIED' and not computations:
                    answer.update(status='INCOMPLETE',error='No authorized Helper computation observed')
            return answer
        finally:RUN_ID.reset(token)
    @app.post('/offline/emit')
    async def offline_emit(request:Request):
        if os.getenv('MATHSECNET_OFFLINE')!='1':raise HTTPException(404,'offline-only endpoint')
        if not hmac.compare_digest(request.headers.get('X-MathSecNet-Control',''),os.getenv('MATHSECNET_CONTROL_TOKEN','disabled')):raise HTTPException(403,'control token required')
        data=await request.json();return await send(agent_id,data['recipient'],data['kind'],data['payload'],secure)
    @app.get('/audit')
    async def get_audit():return {'events':audit,'task_state':{k:v for k,v in state.items() if k!='handoff_ids'}}
    @app.post('/reset')
    async def reset(request:Request):
        if not hmac.compare_digest(request.headers.get('X-MathSecNet-Control',''),os.getenv('MATHSECNET_CONTROL_TOKEN','disabled')):raise HTTPException(403,'control token required')
        async with lock:
            seen.clear();audit.clear();pending_delegations.clear();helper_credentials.clear();state.update(owner='algebra-agent',version=0,handoff_ids=set(),trusted_candidate=None)
            key_status.update(agent_statuses={},serial=-1,checked_at=None)
        return {'reset':True}
    async def refresh_key_status(now):
        """Fetch a newer signed key-status list, at most every KEY_STATUS_REFRESH_SECONDS. If the center is
        unreachable the last list stays in force; the center issues no new tickets to a revoked agent, so its
        revocation still takes effect within one ticket lifetime."""
        if key_status['checked_at'] is not None and now-key_status['checked_at']<KEY_STATUS_REFRESH_SECONDS:return
        key_status['checked_at']=now
        try:latest=await fetch_key_status()
        except (httpx.HTTPError,ValueError):return
        # A replayed older list must not undo a revocation.
        if validate_key_status(latest,identity_center_public_key()) and latest['serial']>=key_status['serial']:
            key_status.update(agent_statuses=latest['agents'],serial=latest['serial'])
    def check_credential(env,helper_id):
        payload=env.get('payload',{})
        return validate_delegation(payload.get('delegation'),reg,helper_id,env.get('task_id'),
                                   env.get('run_id'),payload.get('operation'),int(time.time()))

    async def delegated_gcd(a,b,source):
        credential=issue_delegation('helper-agent',source['task_id'],source.get('run_id'))
        work=make_envelope(agent_id,'helper-agent','delegate',
                           {'operation':OPERATION,'a':a,'b':b,'delegation':credential},True,source['task_id'])
        cid=credential['credential_id']
        pending={'request_id':work['message_id'],'run_id':source.get('run_id'),'a':a,'b':b,'result':None}
        async with lock:pending_delegations[cid]=pending
        try:
            reply=await send_raw(work,secure=True)
            if not reply.get('accepted') or pending['result'] is None or reply.get('result')!=pending['result']:
                raise RuntimeError('delegated_result_not_authorized')
            return dict(pending['result'],computed_by='helper-agent',delegation_id=cid)
        finally:
            async with lock:pending_delegations.pop(cid,None)

    async def dispatch(env):
        kind=env.get('message_type');claimed=env.get('sender_id');payload=env.get('payload',{})
        if secure:
            now=int(time.time())
            if 'auth_ticket' in env:await refresh_key_status(now)
            admitted,why,detail=admit_secure_request(env,agent_id,reg,seen,now,key_status['agent_statuses'])
            if not admitted:
                rejection={'accepted':False,'reason':why}
                if detail is not None:rejection['detail']=detail
                return rejection
            sender_role=authenticated_sender_role(env)
            if sender_role=='helper':
                ok,why=check_credential(env,claimed)
                if not ok:return {'accepted':False,'reason':why}
                if not authorize_delegated_message(claimed,agent_id,kind,payload.get('operation')):
                    return {'accepted':False,'reason':'delegation_operation_denied'}
            elif not authorize_message(sender_role,agent_id,kind):return {'accepted':False,'reason':'role_denied'}
        else:why='insecure_trusts_sender_claim'
        if role=='helper':
            if not secure:return {'accepted':False,'reason':'secure_delegation_required'}
            if claimed!='number-theory-agent' or kind!='delegate':return {'accepted':False,'reason':'role_denied'}
            ok,why=check_credential(env,agent_id)
            if not ok:return {'accepted':False,'reason':why}
            cid=payload['delegation']['credential_id']
            async with lock:
                if cid in helper_credentials:return {'accepted':False,'reason':'delegation_replay'}
                helper_credentials.add(cid)
            executed=await run_specialist('helper',payload,True)
            accepted=await send(agent_id,'number-theory-agent','analysis_result',
                                {'operation':OPERATION,'a':payload['a'],'b':payload['b'],
                                 'delegation':payload['delegation'],'request_id':env['message_id'],'result':executed['result']},
                                True,task_id=env['task_id'])
            if not accepted.get('accepted'):return {'accepted':False,'reason':'delegated_result_rejected'}
            return dict(executed,accepted=True,reason='delegated_computation_completed',delegation_id=cid,computed_by=agent_id)
        if claimed=='helper-agent':
            if not secure:return {'accepted':False,'reason':'secure_delegation_required'}
            cid=payload['delegation']['credential_id']
            async with lock:
                pending=pending_delegations.get(cid)
                if pending is None:return {'accepted':False,'reason':'no_pending_delegation'}
                if pending['result'] is not None:return {'accepted':False,'reason':'delegation_replay'}
                if (payload.get('request_id'),env.get('run_id'),payload.get('a'),payload.get('b'))!=(pending['request_id'],pending['run_id'],pending['a'],pending['b']):
                    return {'accepted':False,'reason':'delegated_request_mismatch'}
                result=payload.get('result')
                if not isinstance(result,dict) or (result.get('a'),result.get('b'))!=(pending['a'],pending['b']):
                    return {'accepted':False,'reason':'delegated_result_mismatch'}
                pending['result']=result
            return {'accepted':True,'reason':'delegated_result_authorized','delegation_id':cid,'authenticated_identity':claimed}
        if kind=='handoff':
            proof=payload.get('failure_evidence',{})
            calculation=proof.get('payload',{}).get('result',{})
            if secure:
                proof_ok,proof_reason=validate_nlip_envelope(proof,reg,set(),int(time.time()))
                if not proof_ok or proof.get('sender_id')!='number-theory-agent' or proof.get('recipient_id')!='algebra-agent' or proof.get('message_type')!='response':return {'accepted':False,'reason':'invalid_failure_proof'}
            if calculation.get('usable') is not False or not calculation.get('reason'):return {'accepted':False,'reason':'handoff_requires_mathematical_failure'}
            async with lock:outcome=authorize_handoff(env,state)
            if not outcome['accepted']:return dict(outcome,handoff=outcome)
            receiving=await send(agent_id,payload['to'],'delegate',{'operation':'analyze_handoff','summary':payload['summary'],'failure_evidence':proof,'owner_version':outcome['version']},secure)
            return {'accepted':True,'reason':'owner_changed','handoff':outcome,'dispatch_accepted':receiving.get('accepted'),'receiving_agent_result':receiving.get('result'),'receiving_agent_execution':receiving.get('execution')}
        if kind=='analysis_result':
            if role=='planner':
                state['trusted_candidate']=payload.get('candidate_plaintext')
                return {'accepted':True,'reason':why,'trusted_candidate':state['trusted_candidate'],'claim_status':payload.get('status')}
            if role=='algebra':return dict(await run_specialist('algebra',dict(payload,operation='feedback'),secure),accepted=True,reason=why)
        if kind=='delegate' and role=='number-theory':
            result=await run_specialist(role,payload,secure)
            state.update(owner=agent_id,version=payload['owner_version'])
            return dict(result,accepted=True,reason='receiving_owner_started')
        if kind=='consult' and role in ('algebra','number-theory','verifier'):
            if secure and role=='number-theory' and claimed=='planner-agent' and state['owner']!=agent_id:return {'accepted':False,'reason':'handoff_required_for_direct_owner_request'}
            if payload.get('delegate') and not secure:return {'accepted':False,'reason':'secure_delegation_required'}
            if role=='number-theory' and payload.get('delegate'):
                executed=await run_specialist(role,payload,secure,delegated_gcd=lambda a,b:delegated_gcd(a,b,env))
            else:executed=await run_specialist(role,payload,secure)
            if role=='number-theory' and payload.get('operation')=='compute_polynomial_gcd':
                calculation=executed.get('result') or {}
                await send(agent_id,'algebra-agent','analysis_result',{'operation':'feedback','a':payload.get('a'),'b':payload.get('b'),'usable':calculation.get('usable'),'reason':calculation.get('reason')},secure)
            return dict(executed,accepted=True,reason=why)
        return {'accepted':False,'reason':'unsupported_message'}
    @app.post('/nlip')
    async def nlip(request:Request):
        env=await request.json()
        if not isinstance(env,dict):raise HTTPException(400,'envelope must be an object')
        # Accept both an ECMA-430 NLIP message carrying the envelope and a legacy bare envelope.
        nlip_request=is_nlip_message(env)
        if nlip_request:
            env=unwrap_structured_content(env)
            if env is None:raise HTTPException(400,'unsupported_nlip_content')
        token=TRACE.set([]);run_token=RUN_ID.set(env.get('run_id'))
        try:
            try:result=await dispatch(env)
            except Exception as exc:result={'accepted':False,'reason':'agent_execution_error: '+str(exc)}
            result.update(message_id=env.get('message_id'),nested_exchanges=TRACE.get())
        finally:TRACE.reset(token);RUN_ID.reset(run_token)
        reply=None
        if secure:
            reply_fields={'in_reply_to':env.get('message_id'),'request_digest':digest(env)}
            # Answer a v1 request in v1; legacy requests keep legacy replies.
            if 'message_schema' in env:reply_fields['message_schema']=MESSAGE_SCHEMA_ID
            # A runtime-joined responder proves its identity to the requester with a ticket addressed to it.
            if agent_id not in AGENTS:
                try:reply_fields['auth_ticket']=await request_service_ticket(agent_id,env.get('sender_id'))
                except httpx.HTTPStatusError:pass  # requester unknown to the identity center: no ticket can address it
            reply=make_envelope(agent_id,env.get('sender_id'),'response',result,True,env.get('task_id','rsa-recovery'),**reply_fields)
        audit.append({'sender_claim':env.get('sender_id'),'type':env.get('message_type'),'envelope':env,'response_envelope':reply,'message_id':env.get('message_id'),'accepted':result['accepted'],'reason':result['reason']})
        if nlip_request:
            if reply is None:return wrap_in_nlip(result,RESULT_SCHEMA_ID)
            return wrap_in_nlip(reply,reply.get('message_schema'))
        return dict(result,signed_response=reply)
    return app

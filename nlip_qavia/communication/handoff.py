"""Atomic owner transition contract; caller holds its task-state lock."""
from ..security.identity import AGENTS

def authorize_handoff(verified_message, task_state, policy=None):
    msg,state=verified_message,task_state
    p=msg.get('payload',{})
    if msg.get('task_id')!='rsa-recovery' or msg.get('recipient_id')!='planner-agent':return {'accepted':False,'reason':'wrong_task_or_router'}
    if msg.get('message_type')!='handoff':return {'accepted':False,'reason':'wrong_type'}

    if msg.get('sender_id')!=state['owner'] or p.get('from')!=state['owner']:
        return {'accepted':False,'reason':'not_current_owner'}

    target=p.get('to')
    permitted={('algebra-agent','number-theory-agent')} if policy is None else policy
    if target not in AGENTS or (state['owner'],target) not in permitted:return {'accepted':False,'reason':'unauthorized_transition'}
    if not isinstance(p.get('summary'),str) or not p['summary'].strip():return {'accepted':False,'reason':'missing_summary'}
    if not isinstance(p.get('failure_evidence'),dict):return {'accepted':False,'reason':'missing_failure_evidence'}
    if type(p.get('owner_version')) is not int or p['owner_version']!=state['version']:return {'accepted':False,'reason':'stale_version'}
    if not msg.get('message_id') or msg['message_id'] in state['handoff_ids']:return {'accepted':False,'reason':'duplicate_handoff'}
    state['owner']=target;state['version']+=1;state['handoff_ids'].add(msg['message_id'])
    return {'accepted':True,'reason':'owner_changed','owner':state['owner'],'version':state['version']}

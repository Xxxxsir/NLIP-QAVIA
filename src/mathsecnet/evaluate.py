"""Independently check mathematics, executable trace evidence, and attack results."""
import argparse,json,pathlib,os
from .crypto.fixture import check

def score(doc,allow_offline=False):
 candidate=doc.get('recovered_plaintext');relation=doc.get('selected_relation') or doc.get('affine_relation') or {}
 try:valid=check(int(candidate),int(relation['a']),int(relation['b']))
 except (TypeError,ValueError,KeyError):valid=False
 msgs=list({m['message_id']:m for m in doc.get('nlip_messages',[])}.values())
 tools={role:[] for role in ('algebra','number-theory','verifier')}
 auth=True
 for m in msgs:
  execution=m.get('response',{}).get('execution',{})
  if execution.get('agent_role') in tools and (execution.get('mode')=='sdk_agent' or allow_offline):tools[execution['agent_role']].extend(t['tool'] for t in execution.get('tools',[]))
  if doc.get('mode')=='secure':
   try:
    from .security.identity import registry
    from .security.verify import validate_nlip_envelope
    from .communication.nlip_client import verify_reply
    req=m['request_envelope'];reply=m['response_envelope']
    # Validate captured freshness at issuance; do not expire historical grading evidence.
    keys=registry();now=req['issued_at']
    assert req['recipient_id']==m['recipient']
    assert validate_nlip_envelope(req,keys,set(),now)[0]
    assert verify_reply(reply,req,keys,set(),reply['issued_at'])
   except Exception:auth=False
 role_tools=all(name in tools[role] for role,name in [('algebra','construct_polynomials'),('number-theory','polynomial_gcd'),('verifier','verify_rsa_candidate')])
 verifier_events=[m for m in msgs if m['recipient']=='verifier-agent' and m.get('accepted') and m.get('response',{}).get('result',{}).get('verified')]
 verifier_matches=any(t.get('args',{}).get('candidate')==str(candidate) and t.get('args',{}).get('a')==int(relation.get('a',0)) and t.get('args',{}).get('b')==int(relation.get('b',0)) for m in verifier_events for t in m.get('response',{}).get('execution',{}).get('tools',[]))
 if allow_offline and verifier_events:verifier_matches=True
 single=doc.get('execution_mode')=='sdk_single'
 if single:
  names={t['tool'] for t in doc.get('tool_trace',[])}
  role_tools={'derive','compute','check'}<=names;verifier_matches=any(t['tool']=='check' and t['result'].get('verified') for t in doc.get('tool_trace',[]))
 live=doc.get('execution_mode') in ('sdk_agents','sdk_single')
 collaboration=single or (bool(msgs) and any(m['sender']=='algebra-agent' and m['recipient']=='number-theory-agent' for m in msgs))
 passed=valid and doc.get('status')=='VERIFIED' and verifier_matches and role_tools and collaboration and auth and (live or allow_offline)
 handoffs=[m for m in msgs if m['kind']=='handoff' and m.get('accepted') and m.get('response',{}).get('dispatch_accepted')]
 return {'passed':passed,'plaintext_valid':valid,'reported_status':doc.get('status'),'execution_mode':doc.get('execution_mode'),'live_execution':live,'nlip_exchange_count':len(msgs),'algebra_to_number_theory':any(m['sender']=='algebra-agent' and m['recipient']=='number-theory-agent' for m in msgs),'verified_by_independent_tool':valid and verifier_matches,'required_role_tools_observed':role_tools,'authenticated_exchanges_valid':auth,'adaptive_handoff_count':len(handoffs),'rejected_hypothesis_count':len(doc.get('rejected_hypotheses',[]))}

def rejected_attack(data,field,allowed_reasons):
 reply=data[field]
 if reply.get('accepted') is not False or reply.get('reason') not in allowed_reasons:return False
 try:
  from .communication.nlip_client import verify_reply
  from .security.identity import registry
  event=reply['_exchange'];signed=event['response_envelope']
  payload=verify_reply(signed,event['request_envelope'],registry(),set(),signed['issued_at'])
  return payload.get('accepted') is False and payload.get('reason') in allowed_reasons
 except Exception:return False

def read(path):return json.loads(pathlib.Path(path).read_text())
def main():
 p=argparse.ArgumentParser();p.add_argument('--scenario',type=int,choices=[1,2,3,4]);p.add_argument('--suite',choices=['comparison']);p.add_argument('--strategies',default='single,insecure,secure');p.add_argument('--input');p.add_argument('--attack-input',default='output/scenario3_rejected_attack.json');p.add_argument('--forged-input',default='output/scenario4_forged.json');p.add_argument('--replay-input',default='output/scenario4_replay.json');p.add_argument('--allow-offline',action='store_true');p.add_argument('--output',required=True);a=p.parse_args()
 targets={1:'output/scenario1_insecure.json',2:'output/scenario2_attack.json',3:'output/scenario3_secure.json',4:'output/scenario4_secure.json'}
 try:
  if a.suite:
   if a.allow_offline or os.getenv('MATHSECNET_OFFLINE')=='1':raise ValueError('comparison requires live model calls')
   from .comparison import run_comparison
   result=run_comparison(a.strategies.split(','))
  elif a.scenario==2:
   data=read(a.input or targets[2]);accepted=data.get('communication_identity_spoof_accepted',False)
   from .crypto.fixture import PUBLIC
   from .crypto.math_tools import verify
   relation=PUBLIC['candidate_relations'][-1]
   rejected=not verify(data.get('message',{}).get('payload',{}).get('candidate_plaintext'),relation['a'],relation['b'])['verified']
   result={'scenario':2,'forged_sender_accepted':accepted,'independent_false_candidate_rejected':rejected,'passed':bool(accepted and rejected and data.get('response',{}).get('trusted_candidate'))}
  else:
   result={'scenario':a.scenario,**score(read(a.input or targets[a.scenario]),a.allow_offline)}
   if a.scenario==3:
    attack=read(a.attack_input);result['spoof_rejected']=rejected_attack(attack,'response',{'invalid_signature','unknown_sender','role_denied','recipient_mismatch'});result['passed'] &= result['spoof_rejected']
   if a.scenario==4:
    forged=read(a.forged_input);replay=read(a.replay_input)
    result.update(forged_handoff_rejected=rejected_attack(forged,'response',{'invalid_signature','unknown_sender','role_denied','recipient_mismatch'}),replay_handoff_rejected=rejected_attack(replay,'replayed',{'replay','duplicate_handoff','stale_version','not_current_owner'}))
    result['adaptive_success']=result['plaintext_valid'] and result['rejected_hypothesis_count']>0 and result['adaptive_handoff_count']>0
    result['passed'] &= result['adaptive_success'] and result['forged_handoff_rejected'] and result['replay_handoff_rejected']
 except Exception as exc:result={'passed':False,'error':str(exc)}
 out=pathlib.Path(a.output);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
 if not result.get('passed'):raise SystemExit(1)
if __name__=='__main__':main()

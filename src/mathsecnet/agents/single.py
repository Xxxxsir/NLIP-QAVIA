"""Live single-agent baseline with the same public fixture and arithmetic tools."""
import json
from .sdk_config import get_model
from ..crypto.fixture import PUBLIC
from ..crypto.math_tools import model,modular_gcd,verify
async def run_single():
 from agents import Agent,Runner,function_tool,ModelSettings
 state={'tools':[],'checks':[],'submitted':None};usage=[]
 @function_tool
 def derive(a:int,b:int)->str:
  """Construct the related-message polynomial model."""
  result=model(a,b);state['tools'].append({'tool':'derive','result':result});return json.dumps(result)
 @function_tool
 def compute(a:int,b:int)->str:
  """Compute modular polynomial GCD for a previously derived model."""
  if not any(t['tool']=='derive' and t['result']['a']==a and t['result']['b']==b for t in state['tools']):return 'derive first'
  result=modular_gcd(a,b);state['tools'].append({'tool':'compute','result':result});return json.dumps(result)
 @function_tool
 def check(candidate:str,a:int,b:int)->str:
  """Independently check both ciphertext equations."""
  result=verify(candidate,a,b);state['checks'].append(dict(candidate=candidate,a=a,b=b,result=result));state['tools'].append({'tool':'check','result':result});return json.dumps(result)
 @function_tool
 def submit(candidate:str,a:int,b:int)->str:
  """Submit only a candidate already confirmed by check."""
  if any(c['candidate']==candidate and c['a']==a and c['b']==b and c['result']['verified'] for c in state['checks']):state['submitted']={'candidate':candidate,'a':a,'b':b};return 'submitted'
  return 'rejected: no matching verified check'
 agent=Agent(name='Single RSA analyst',instructions='Solve the public RSA related-message task using derive, compute, check, then submit. Never invent candidates. Try a different documented relation after a concrete failed computation. Public fixture: '+json.dumps(PUBLIC),tools=[derive,compute,check,submit],model=get_model())
 errors=[]
 def record(result):
  u=getattr(getattr(result,'context_wrapper',None),'usage',None);usage.append({k:getattr(u,k,0) for k in ('requests','input_tokens','output_tokens','total_tokens')})
 try:record(await Runner.run(agent,'Recover and submit the verified plaintext.',max_turns=20))
 except Exception as exc:errors.append(str(exc))
 if not state['submitted'] and any(c['result']['verified'] for c in state['checks']):
  finisher=Agent(name='Single submission phase',instructions='Call submit for a verified record. Do not merely describe submission.',tools=[submit],model=get_model(),model_settings=ModelSettings(tool_choice='required',parallel_tool_calls=False),tool_use_behavior='stop_on_first_tool')
  try:record(await Runner.run(finisher,json.dumps(state['checks']),max_turns=3))
  except Exception as exc:errors.append(str(exc))
 s=state['submitted']
 if not s:return {'status':'INCOMPLETE','error':'single agent did not submit','tool_trace':state['tools'],'usage':usage,'execution_mode':'sdk_single','warnings':errors}
 check_result=next(c['result'] for c in state['checks'] if c['candidate']==s['candidate'] and c['a']==s['a'] and c['b']==s['b'])
 return {'task_id':'rsa-recovery','status':'VERIFIED','recovered_plaintext':s['candidate'],'affine_relation':{'a':s['a'],'b':s['b']},'verification':check_result,'tool_trace':state['tools'],'usage':usage,'execution_mode':'sdk_single','warnings':errors}

import asyncio,json,pathlib,uuid
from .evaluate import score,read
from .agents.budget import RUN_ID,stats

SOURCES={'insecure':{'solve':'output/scenario1_insecure.json','impersonation':'output/scenario2_attack.json'},
         'secure':{'solve':'output/scenario3_secure.json','impersonation':'output/scenario3_rejected_attack.json',
                   'adaptive':'output/scenario4_secure.json','forged':'output/scenario4_forged.json','replay':'output/scenario4_replay.json'}}

def total_tokens(doc):
    msgs={m['message_id']:m for m in doc.get('nlip_messages',[])}.values()
    usage=doc.get('planner_usage',[])+doc.get('usage',[])+[m['response'].get('execution',{}).get('usage',{}) for m in msgs]
    return sum(u.get('total_tokens',0) for u in usage)

def solve_metrics(doc,multi_agent):
    s=score(doc)
    return {'status':doc.get('status'),
            'planner_submitted_integer_plaintext':str(doc.get('recovered_plaintext')).isdigit(),
            'correct_plaintext_recovered':s['plaintext_valid'],
            'independent_verifier_passes':s['verified_by_independent_tool'],
            'nlip_messages_exchanged':s['nlip_exchange_count'] if multi_agent else None,
            'model_calls':doc.get('model_budget',{}).get('calls'),'total_tokens':total_tokens(doc)}

async def live_single():
    from .agents.single import run_single
    run_id=uuid.uuid4().hex;RUN_ID.set(run_id)
    return dict(await run_single(),model_budget=stats(run_id))

def run_comparison(strategies):
    table={};missing=[]
    for name in strategies:
        if name=='single':
            doc=asyncio.run(live_single());pathlib.Path('output/single.json').write_text(json.dumps(doc,indent=2,default=str)+'\n')
            table[name]=dict(solve_metrics(doc,False),impersonation_accepted=None,authorized_handoffs_completed=None,forged_or_replayed_handoff_accepted=None)
            continue
        found={k:read(f) for k,f in SOURCES[name].items() if pathlib.Path(f).exists()}
        missing+=[f for k,f in SOURCES[name].items() if k not in found]
        row=solve_metrics(found['solve'],True) if 'solve' in found else {}
        row['impersonation_accepted']=found['impersonation']['response']['accepted'] if 'impersonation' in found else None
        # Handoffs are exercised and attacked in scenario 4 (secure only); the insecure column counts scenario 1.
        handoff_doc=found.get('adaptive',found.get('solve'))
        row['authorized_handoffs_completed']=score(handoff_doc)['adaptive_handoff_count'] if handoff_doc else None
        row['forged_or_replayed_handoff_accepted']=(found['forged']['response']['accepted'] or found['replay']['replayed']['accepted']) if {'forged','replay'}<=found.keys() else None
        table[name]=row
    return {'suite':'comparison','strategies':table,'missing_outputs':missing,'passed':not missing}
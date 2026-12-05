"""Signed requests and request-bound signed responses, with nested exchange evidence."""
import contextvars,time,uuid
import httpx
from ..security.identity import AGENTS,load_own_key,PORTS,IDENTITY_CENTER_PORT,registry
from ..security.canonical import canonical,digest,within_canonical_profile
from ..security.ticket import challenge_signing_bytes
from ..schema_registry import MESSAGE_SCHEMA_ID,validate_message_schema
from .nlip_wire import nlip_wire_enabled,unwrap_structured_content,wrap_in_nlip
from ..agents.budget import RUN_ID
from ..security.verify import validate_nlip_envelope
TRACE=contextvars.ContextVar('mathsecnet_trace',default=None)
REPLIES=set()

def make_envelope(sender,recipient,kind,payload,sign=True,task_id='rsa-recovery',**fields):
    now=int(time.time())
    msg=dict(
        sender_id=sender,
        recipient_id=recipient,
        task_id=task_id,
        message_type=kind,
        message_id=uuid.uuid4().hex,
        issued_at=now,
        expires_at=now+240,
        payload=payload,
        **fields)
    if RUN_ID.get():msg['run_id']=RUN_ID.get()
    if sign:msg['signature']=load_own_key(sender).sign(canonical(msg)).hex()
    return msg

def verify_reply(reply,request,keys=None,seen=None,now=None):
    if not isinstance(reply,dict):raise ValueError('missing signed response')
    if reply.get('sender_id')!=request['recipient_id'] or reply.get('recipient_id')!=request['sender_id']:raise ValueError('response identity mismatch')
    if reply.get('message_type')!='response' or reply.get('in_reply_to')!=request['message_id'] or reply.get('request_digest')!=digest(request) or reply.get('task_id')!=request['task_id']:raise ValueError('response request binding mismatch')
    if 'message_schema' in reply and not within_canonical_profile(reply):raise ValueError('response rejected: outside_canonical_profile')
    ok,reason=validate_nlip_envelope(reply,keys or registry(),seen if seen is not None else REPLIES,int(time.time()) if now is None else now)
    if not ok:raise ValueError('response rejected: '+reason)
    if 'message_schema' in reply:
        schema_ok,schema_reason,schema_detail=validate_message_schema(reply)
        if not schema_ok:raise ValueError(f'response rejected: {schema_reason}: {schema_detail}')
    return reply['payload']

async def request_service_ticket(agent_id,audience_id):
    """A runtime-registered agent proves possession of its own key to the identity center to get a ticket."""
    center_url=f'http://127.0.0.1:{IDENTITY_CENTER_PORT}'
    async with httpx.AsyncClient(timeout=10) as client:
        response=await client.post(center_url+'/challenge',json={'agent_id':agent_id,'audience_id':audience_id})
        response.raise_for_status()
        challenge=response.json()
        proof=load_own_key(agent_id).sign(challenge_signing_bytes(challenge)).hex()
        response=await client.post(center_url+'/ticket',json={'challenge_id':challenge['challenge_id'],'signature':proof})
        response.raise_for_status()
        return response.json()

async def look_up_registered_port(agent_id):
    """Where a runtime-joined agent receives messages, from the identity center's directory."""
    async with httpx.AsyncClient(timeout=10) as client:
        response=await client.get(f'http://127.0.0.1:{IDENTITY_CENTER_PORT}/directory/{agent_id}')
        response.raise_for_status()
        return response.json()['port']

async def fetch_key_status():
    """The identity center's signed key-status list; the caller verifies the center signature."""
    async with httpx.AsyncClient(timeout=2) as client:
        response=await client.get(f'http://127.0.0.1:{IDENTITY_CENTER_PORT}/key-status')
        response.raise_for_status()
        return response.json()

async def send(sender,recipient,kind,payload,secure=False,task_id='rsa-recovery'):
    envelope_fields={}
    # The NLIP profile always carries v1 (schema-tagged) envelopes.
    if nlip_wire_enabled():envelope_fields['message_schema']=MESSAGE_SCHEMA_ID
    # A runtime-joined sender is in no receiver's static registry: it proves its identity with a fresh ticket.
    if secure and sender not in AGENTS:envelope_fields['auth_ticket']=await request_service_ticket(sender,recipient)
    return await send_raw(make_envelope(sender,recipient,kind,payload,sign=secure,task_id=task_id,**envelope_fields),recipient,secure)

async def send_raw(envelope,recipient=None,secure=False):
    destination=recipient or envelope['recipient_id']
    # Provisioned agents have fixed addresses; a runtime-joined agent is found through the identity center.
    if destination in PORTS:destination_port=PORTS[destination]
    else:destination_port=await look_up_registered_port(destination)
    use_nlip=nlip_wire_enabled()
    body=envelope
    if use_nlip:body=wrap_in_nlip(envelope,envelope.get('message_schema'))
    async with httpx.AsyncClient(timeout=180) as client:
        response=await client.post(f'http://127.0.0.1:{destination_port}/nlip',json=body)
        response.raise_for_status();wire=response.json()
    if use_nlip:
        # NLIP reply content: the signed reply envelope (secure) or the bare result (insecure baseline).
        content=unwrap_structured_content(wire)
        if content is None:raise ValueError('reply is not a structured NLIP message')
        signed=content if secure else None
        payload=verify_reply(signed,envelope) if secure else content
    else:
        signed=wire.get('signed_response')
        payload=verify_reply(signed,envelope) if secure else {k:v for k,v in wire.items() if k!='signed_response'}
    event={'sender':envelope['sender_id'],
           'recipient':destination,
           'kind':envelope['message_type'],
           'message_id':envelope['message_id'],
           'response_id':signed.get('message_id') if signed else None,
           'accepted':payload.get('accepted'),
           'authenticated':secure,
           'request_envelope':envelope,
           'response_envelope':signed,
           'response':{k:v for k,v in payload.items() if k!='nested_exchanges'}}
    if TRACE.get() is not None:TRACE.get().extend([event]+payload.get('nested_exchanges',[]))
    return dict(payload,_exchange=event)

"""Controlled local rogue sender. See python -m src.mathsecnet.cli attack."""
from ..communication.nlip_client import make_envelope

def impersonate_number_theory():
    env=make_envelope('rogue-agent','planner-agent','analysis_result',
                      {'candidate_plaintext':'12346','status':'verified'},sign=True)
    env['sender_id']='number-theory-agent'
    return env

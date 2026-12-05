"""Short-lived, non-transitive authority for one Helper GCD computation."""
import time
import uuid

from cryptography.exceptions import InvalidSignature

from .canonical import canonical
from .identity import AGENTS, load_own_key

OPERATION = 'compute_polynomial_gcd'
MAX_LIFETIME = 240
DELEGATION_AUTHORITY = {('number-theory-agent', 'helper-agent', OPERATION)}


def issue_delegation(helper_id, task_id, run_id, operation=OPERATION, *, now=None, lifetime=MAX_LIFETIME):
    """Only the Number Theory process can sign this narrowly scoped credential."""
    issuer = 'number-theory-agent'
    if (issuer, helper_id, operation) not in DELEGATION_AUTHORITY:
        raise ValueError('unauthorized_delegation')
    if task_id != 'rsa-recovery' or not isinstance(run_id, str) or not run_id:
        raise ValueError('invalid_delegation_scope')
    if type(lifetime) is not int or not 0 < lifetime <= MAX_LIFETIME:
        raise ValueError('invalid_delegation_lifetime')
    now = int(time.time()) if now is None else now
    credential = {
        'credential_type': 'mathsecnet-delegation-v1', 'credential_id': uuid.uuid4().hex,
        'issuer_id': issuer, 'subject_id': helper_id, 'audience_id': issuer,
        'task_id': task_id, 'run_id': run_id, 'operation': operation,
        'issued_at': now, 'expires_at': now + lifetime,
    }
    credential['signature'] = load_own_key(issuer).sign(canonical(credential)).hex()
    return credential


def validate_delegation(credential, registry, helper_id, task_id, run_id, operation, now):
    """Authenticate the issuer and check authority independently of message identity."""
    if not isinstance(credential, dict):
        return False, 'missing_delegation'
    issuer = credential.get('issuer_id')
    if not isinstance(issuer, str) or issuer not in registry:
        return False, 'unknown_delegation_issuer'
    if AGENTS.get(issuer) != 'number-theory' or (issuer, 'helper-agent', OPERATION) not in DELEGATION_AUTHORITY:
        return False, 'unauthorized_delegation_issuer'
    try:
        registry[issuer].verify(bytes.fromhex(credential.get('signature', '')), canonical(credential))
    except (TypeError, ValueError, InvalidSignature):
        return False, 'invalid_delegation_signature'
    if credential.get('credential_type') != 'mathsecnet-delegation-v1' or not isinstance(credential.get('credential_id'), str) or not credential['credential_id']:
        return False, 'invalid_delegation'
    # The Helper joins at runtime, so its authority comes from DELEGATION_AUTHORITY, not the static identity table.
    if credential.get('subject_id') != helper_id or (issuer, helper_id, OPERATION) not in DELEGATION_AUTHORITY:
        return False, 'delegation_subject_mismatch'
    if credential.get('audience_id') != 'number-theory-agent':
        return False, 'delegation_audience_mismatch'
    if task_id != 'rsa-recovery' or credential.get('task_id') != task_id:
        return False, 'delegation_task_mismatch'
    if not isinstance(run_id, str) or not run_id or credential.get('run_id') != run_id:
        return False, 'delegation_run_mismatch'
    if operation != OPERATION or credential.get('operation') != operation:
        return False, 'delegation_operation_denied'
    issued, expires = credential.get('issued_at'), credential.get('expires_at')
    if type(issued) is not int or type(expires) is not int or not issued <= now < expires or not 0 < expires - issued <= MAX_LIFETIME:
        return False, 'delegation_expired_or_invalid'
    return True, 'delegation_authorized'

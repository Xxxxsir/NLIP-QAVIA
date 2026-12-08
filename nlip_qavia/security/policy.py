PERMISSIONS = {
    ('planner', 'algebra-agent', 'consult'),
    ('planner', 'number-theory-agent', 'consult'),
    ('planner', 'number-theory-agent', 'delegate'),
    ('planner', 'verifier-agent', 'consult'),
    ('algebra', 'number-theory-agent', 'consult'),
    ('algebra', 'planner-agent', 'handoff'),
    ('number-theory', 'algebra-agent', 'analysis_result'),
    ('number-theory', 'helper-agent', 'delegate'),
    # Least-privilege role for runtime-registered auditors: may only ask the Verifier to check a candidate.
    ('auditor', 'verifier-agent', 'consult'),
}
# Roles held only by runtime-registered agents. An auditor's rights are listed above; a helper has
# none of its own and may act only under a Number Theory delegation credential.
RUNTIME_ONLY_ROLES = {'auditor', 'helper'}

def authorize_message(sender_role, recipient_id, message_type):
    """Return True only for a message the matrix allows; deny everything else."""
    return (sender_role, recipient_id, message_type) in PERMISSIONS


def authorize_delegated_message(sender_id, recipient_id, message_type, operation):
    """A valid scoped credential is additionally required by the receiving server."""
    return (sender_id, recipient_id, message_type, operation) == (
        'helper-agent', 'number-theory-agent', 'analysis_result', 'compute_polynomial_gcd')


"""A separately authenticated specialist with exactly one computation tool."""
import json

from ..crypto.math_tools import modular_gcd


def build_agent(state):
    from agents import function_tool
    from .sdk_config import make_agent

    @function_tool
    def compute_polynomial_gcd(a: int, b: int) -> str:
        """Compute only the modular polynomial GCD for the authorized relation."""
        if (a, b) != state['authorized_relation']:
            raise ValueError('delegated_relation_mismatch')
        result = modular_gcd(a, b)
        state['tool_calls'].append({'tool': 'compute_polynomial_gcd', 'args': {'a': a, 'b': b}, 'result': result})
        state['result'] = result
        return json.dumps(result)

    return make_agent('Temporary GCD Helper',
                      'You are Helper Agent, never Number Theory. Invoke compute_polynomial_gcd with exactly the authorized a,b. '
                      'Report its result without inventing roots. You cannot delegate, submit plaintexts, or change task ownership.',
                      [compute_polynomial_gcd])

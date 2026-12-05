"""ECMA-430 NLIP wire format for MathSecNet envelopes.

A signed envelope travels unchanged as the content of an NLIP message with format=structured and
subformat=JSON. The NLIP label repeats the envelope's message_schema for routing and logging only;
the signed message_schema inside the content is authoritative. A reply uses the same wire format
as its request: in secure mode its content is the signed reply envelope, in the insecure baseline
(which has no signature) it is the bare result.
"""
import os

RESULT_SCHEMA_ID = 'urn:mathsecnet:core:result:1.0'


def nlip_wire_enabled():
    """MATHSECNET_WIRE=nlip: send NLIP messages carrying v1 envelopes; otherwise send legacy bare envelopes."""
    return os.getenv('MATHSECNET_WIRE') == 'nlip'


def is_nlip_message(body):
    # A bare envelope never has a 'format' member, so its presence identifies an NLIP message.
    return 'format' in body


def wrap_in_nlip(document, label):
    nlip_message = {'format': 'structured', 'subformat': 'JSON', 'content': document}
    if label is not None:
        nlip_message['label'] = label
    return nlip_message


def unwrap_structured_content(nlip_message):
    """Return the JSON object carried by a structured/JSON NLIP message, or None if it carries anything else."""
    format_name = str(nlip_message.get('format', '')).lower()
    subformat_name = str(nlip_message.get('subformat', '')).lower()
    content = nlip_message.get('content')
    if format_name != 'structured' or subformat_name != 'json' or not isinstance(content, dict):
        return None
    return content

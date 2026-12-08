"""Canonical JSON: the JCS-style profile that NLIP-QAVIA signatures cover.

Written from the profile in schemas/README.md, not from the reference implementation:
object members sorted by key, no insignificant whitespace, every character outside printable
ASCII escaped as \\uXXXX, numbers restricted to integers within +/-(2^53 - 1). Other numbers are
refused, because two implementations could otherwise sign different bytes for the same document.
"""
MAX_SAFE_INTEGER = 2 ** 53 - 1
SHORT_ESCAPES = {'"': '\\"', '\\': '\\\\', '\b': '\\b', '\f': '\\f', '\n': '\\n', '\r': '\\r', '\t': '\\t'}


class OutsideCanonicalProfile(ValueError):
    pass


def canonicalize(value):
    """Return the canonical JSON text of value."""
    if value is None:
        return 'null'
    if value is True:
        return 'true'
    if value is False:
        return 'false'
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise OutsideCanonicalProfile(f'integer {value} exceeds 2^53 - 1; send it as a decimal string')
        return str(value)
    if isinstance(value, str):
        return canonicalize_string(value)
    if isinstance(value, list):
        canonical_items = []
        for item in value:
            canonical_items.append(canonicalize(item))
        return '[' + ','.join(canonical_items) + ']'
    if isinstance(value, dict):
        canonical_members = []
        for key in sorted(value):
            if not isinstance(key, str):
                raise OutsideCanonicalProfile(f'object key {key!r} is not a string')
            canonical_members.append(canonicalize_string(key) + ':' + canonicalize(value[key]))
        return '{' + ','.join(canonical_members) + '}'
    raise OutsideCanonicalProfile(f'{type(value).__name__} values are not part of the canonical profile')


def canonicalize_string(text):
    """Printable ASCII (0x20-0x7E) stays literal; everything else is escaped, so the output is pure ASCII."""
    escaped_characters = []
    for character in text:
        code_point = ord(character)
        if character in SHORT_ESCAPES:
            escaped_characters.append(SHORT_ESCAPES[character])
        elif 0x20 <= code_point <= 0x7E:
            escaped_characters.append(character)
        elif code_point <= 0xFFFF:
            escaped_characters.append(f'\\u{code_point:04x}')
        else:
            # Beyond the Basic Multilingual Plane: escape the UTF-16 surrogate pair.
            offset = code_point - 0x10000
            high_surrogate = 0xD800 + (offset >> 10)
            low_surrogate = 0xDC00 + (offset & 0x3FF)
            escaped_characters.append(f'\\u{high_surrogate:04x}\\u{low_surrogate:04x}')
    return '"' + ''.join(escaped_characters) + '"'

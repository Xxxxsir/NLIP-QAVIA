"""Load the JSON Schemas in schemas/ and validate documents and versioned (v1) messages against them.

Command line: python -m src.mathsecnet.schema_registry FILE [--schema SCHEMA_ID]
"""
import argparse
import json
import pathlib
import sys

from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match
from referencing import Registry, Resource

SCHEMA_DIR = pathlib.Path(__file__).resolve().parents[2] / 'schemas'
MESSAGE_SCHEMA_ID = 'urn:mathsecnet:rsa:message:1.0'


def load_schema_registry():
    schema_resources = []
    for schema_path in sorted(SCHEMA_DIR.rglob('*.json')):
        schema_resources.append(Resource.from_contents(json.loads(schema_path.read_text())))
    return Registry().with_resources((resource.id(), resource) for resource in schema_resources)


SCHEMA_REGISTRY = load_schema_registry()


def find_schema_violation(document, schema_id):
    """Return None when the document conforms, otherwise '<JSON path>: <message>' for the most relevant error."""
    validator = Draft202012Validator({'$ref': schema_id}, registry=SCHEMA_REGISTRY)
    error = best_match(validator.iter_errors(document))
    if error is None:
        return None
    return f'{error.json_path}: {error.message}'


def validate_message_schema(envelope):
    """Check a v1 envelope's declared schema name, major version and structure. Returns (ok, reason, detail)."""
    declared_schema = envelope.get('message_schema')
    if not isinstance(declared_schema, str):
        return False, 'schema_invalid', '$.message_schema: must be a string'
    declared_name, _, declared_version = declared_schema.rpartition(':')
    supported_name, _, supported_version = MESSAGE_SCHEMA_ID.rpartition(':')
    if declared_name != supported_name:
        return False, 'unsupported_schema', declared_schema
    if declared_version.split('.')[0] != supported_version.split('.')[0]:
        return False, 'unsupported_schema_version', declared_schema
    # Any minor version of the supported major is checked against this receiver's own copy.
    violation = find_schema_violation(envelope, MESSAGE_SCHEMA_ID)
    if violation is not None:
        return False, 'schema_invalid', violation
    return True, 'schema_valid', None


def main():
    parser = argparse.ArgumentParser(description='Validate a JSON document against the MathSecNet schemas.')
    parser.add_argument('document', help='path to a JSON file')
    parser.add_argument('--schema', help="schema id; default: the message schema named in the document's message_schema")
    args = parser.parse_args()
    document = json.loads(pathlib.Path(args.document).read_text())
    if args.schema is None:
        valid, reason, detail = validate_message_schema(document)
    else:
        detail = find_schema_violation(document, args.schema)
        valid = detail is None
        reason = 'schema_valid' if valid else 'schema_invalid'
    if detail is None:
        print(reason)
    else:
        print(f'{reason}: {detail}')
    if not valid:
        sys.exit(1)


if __name__ == '__main__':
    main()

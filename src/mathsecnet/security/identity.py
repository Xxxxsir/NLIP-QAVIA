"""Agent-owned signing keys (Ed25519 or ML-DSA-65) and public-key trust registry. No deterministic key derivation."""
import json,os,pathlib
from .signing import configured_key_algorithm,generate_private_key,load_private_key_file_bytes,load_public_key,private_key_file_bytes,public_key_text
AGENTS={
    'planner-agent':'planner',
    'algebra-agent':'algebra',
    'number-theory-agent':'number-theory',
    'verifier-agent':'verifier',
    'rogue-agent':'rogue'}
# Addresses of the provisioned agents. Runtime-joined agents (e.g. helper-agent) register their port at the identity center.
PORTS={
    'planner-agent':8100,
    'algebra-agent':8101,
    'number-theory-agent':8102,
    'verifier-agent':8103}
# Trusted ticket issuer for agents registered at runtime; never an NLIP message sender.
IDENTITY_CENTER_ID='identity-center'
IDENTITY_CENTER_PORT=8090

def identity_root():
    return pathlib.Path(os.environ.get('MATHSECNET_IDENTITY_DIR','runtime/identities'))

def provision(root=None):
    """Operator bootstrap. Does not rotate existing keys; each service receives only its own key path.
    New keys use MATHSECNET_KEY_ALGORITHM (default ed25519; ml-dsa-65 is post-quantum)."""
    root=pathlib.Path(root) if root else identity_root();root.mkdir(parents=True,exist_ok=True)
    public={}
    for agent in list(AGENTS)+[IDENTITY_CENTER_ID]:
        path=root/(agent+'.key')
        if not path.exists():
            path.write_bytes(private_key_file_bytes(generate_private_key(configured_key_algorithm())))
            path.chmod(0o600)
        key=load_private_key_file_bytes(path.read_bytes())
        public[agent]=public_key_text(key.public_key())
    # Receivers are pre-configured with the center key separately; it must not become a sender identity.
    center=root/'identity_center.pub';center.write_text(public.pop(IDENTITY_CENTER_ID));center.chmod(0o644)
    trust=root/'public_registry.json';trust.write_text(json.dumps(public,indent=2));trust.chmod(0o644)
    return root

def load_own_key(agent_id):
    """A service can only sign for its launch-time identity, never for an arbitrary sender."""
    if agent_id != os.environ.get('MATHSECNET_AGENT_ID'):
        raise PermissionError('this process does not own the claimed signing identity')
    path=os.environ.get('MATHSECNET_AGENT_KEY_PATH')
    if not path:raise RuntimeError('missing agent-owned key environment; use launch_agents')
    return load_private_key_file_bytes(pathlib.Path(path).read_bytes())

def registry():
    path=identity_root()/'public_registry.json'
    if not path.exists():raise RuntimeError('public identity registry missing: run launch_agents or identity setup')
    entries=json.loads(path.read_text())
    return {name:load_public_key(value) for name,value in entries.items()}

def identity_center_public_key():
    path=identity_root()/'identity_center.pub'
    if not path.exists():raise RuntimeError('identity center public key missing: run launch_agents or identity setup')
    return load_public_key(path.read_text().strip())

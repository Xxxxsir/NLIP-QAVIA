"""Launch independent agent services, each with a separate Ed25519 signing key."""
import argparse,subprocess,sys,time,os,uuid,pathlib
import httpx
from .security.identity import PORTS,IDENTITY_CENTER_ID,IDENTITY_CENTER_PORT,provision

# Agents the operator lets join once the secure system is running, with the role and port registered for each.
RUNTIME_JOINS={'helper-agent':{'role':'helper','port':8104}}

def wait_until_serving(ports,procs):
 """Return once every port answers HTTP; fail if a launched process exits first."""
 for port in ports:
  while True:
   if any(x.poll() is not None for x in procs):raise RuntimeError('Agent service exited')
   try:
    httpx.get(f'http://127.0.0.1:{port}/health',timeout=1)
    break
   except httpx.TransportError:time.sleep(.2)

def main():
 p=argparse.ArgumentParser()
 p.add_argument('--mode',choices=['secure','insecure'],default='insecure')
 args=p.parse_args()
 root=provision().resolve()
 # Operator-only localhost control channel: offline driver, service reset and runtime registration.
 token=uuid.uuid4().hex; ctl=root/'control_token';ctl.write_text(token);ctl.chmod(0o600)
 procs=[];joined=[]
 try:
  for name in PORTS:
   env=os.environ.copy();env.update(MATHSECNET_AGENT_ID=name,MATHSECNET_AGENT_KEY_PATH=str(root/(name+'.key')),MATHSECNET_IDENTITY_DIR=str(root),MATHSECNET_CONTROL_TOKEN=token)
   procs.append(subprocess.Popen([sys.executable,'-m','src.mathsecnet.service','--agent',name,'--mode',args.mode],env=env))
  serving_ports=list(PORTS.values())
  if args.mode=='secure':
   # Ticket issuer for agents registered at runtime; holds only the center signing key.
   env=os.environ.copy();env.update(MATHSECNET_AGENT_ID=IDENTITY_CENTER_ID,MATHSECNET_AGENT_KEY_PATH=str(root/(IDENTITY_CENTER_ID+'.key')),MATHSECNET_IDENTITY_DIR=str(root),MATHSECNET_CONTROL_TOKEN=token)
   procs.append(subprocess.Popen([sys.executable,'-m','src.mathsecnet.identity_center'],env=env))
   serving_ports.append(IDENTITY_CENTER_PORT)
  wait_until_serving(serving_ports,procs)
  if args.mode=='secure':
   # New agents join only once the provisioned agents and the identity center are already serving.
   for name,join_plan in RUNTIME_JOINS.items():
    env=os.environ.copy();env.update(MATHSECNET_IDENTITY_DIR=str(root),MATHSECNET_CONTROL_TOKEN=token)
    joined.append(subprocess.Popen([sys.executable,'-m','src.mathsecnet.join_agent','--agent',name,'--role',join_plan['role'],'--port',str(join_plan['port'])],env=env))
    wait_until_serving([join_plan['port']],procs+joined)
  print(f'Launched {len(PORTS)} agent services with distinct signing keys; Ctrl+C to stop',flush=True)
  while True:
   # Only provisioned agents and the identity center are essential; a joined agent may leave and rejoin.
   if any(x.poll() is not None for x in procs):raise RuntimeError('Agent service exited')
   time.sleep(.5)
 except KeyboardInterrupt:pass
 finally:
  for child in procs+joined:child.terminate()
  for child in procs+joined:
   try:child.wait(timeout=3)
   except subprocess.TimeoutExpired:child.kill()
if __name__=='__main__':main()

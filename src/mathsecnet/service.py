import argparse,uvicorn
from .communication.nlip_server import app_for
from .security.identity import PORTS

def main():
 p=argparse.ArgumentParser();p.add_argument('--agent',choices=PORTS,required=True)
 p.add_argument('--mode',choices=['secure','insecure'],default='insecure');args=p.parse_args()
 uvicorn.run(app_for(args.agent,args.mode=='secure'),host='127.0.0.1',port=PORTS[args.agent],log_level='warning')
if __name__=='__main__':main()

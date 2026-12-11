"""One-command local lab launcher; secrets generated in memory, never in source."""
import logging
import os
from pathlib import Path
import secrets
import threading
from collector import Collector
from main import App
from setup_lab import create_certificates
from security import token_from_env


def main():
    base=Path(__file__).resolve().parent
    data=base/'local_data'; data.mkdir(exist_ok=True)
    certs=data/'certs'; create_certificates(certs)
    # Both components inherit a random environment variable in this local demo.
    if not os.environ.get('NETSCOPE_TOKEN'):
        os.environ['NETSCOPE_TOKEN']=secrets.token_urlsafe(32)
    logging.basicConfig(filename=data/'collector.log',level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    with Collector(0,data/'security_log.db',certs,token_from_env()) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True); worker.start()
        try:
            App(server.server_port,certs/'ca.pem').mainloop()
        finally:
            server.shutdown(); worker.join(2)

if __name__=='__main__':main()

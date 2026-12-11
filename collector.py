"""Lectures 9–13: local HTTPS collector, validation, detection and safe errors."""
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import hmac
import json
import logging
import ssl
import threading
import time
import db
from security import MAX_BODY, token_from_env, validate_event, validate_ip, EVENT_TYPES
from urllib.parse import urlsplit, parse_qs

LOG = logging.getLogger('netscope')


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


class Collector(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, port, database, cert_dir, token):
        self.database = database
        self.token = token
        self.failures = deque()
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(8)
        db.init_db(database)
        super().__init__(('127.0.0.1', port), Handler)
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(Path(cert_dir)/'server.pem'), str(Path(cert_dir)/'server-key.pem'))
            self.context = ctx
        except Exception:
            self.server_close()
            raise

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(3)
        return sock, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            with self.context.wrap_socket(request, server_side=True) as secured:
                self.finish_request(secured, client_address)
        except (ssl.SSLError, OSError):
            LOG.info('Local connection closed or TLS handshake rejected')
        except Exception:
            LOG.exception('Internal request error')
        finally:
            self.shutdown_request(request)
            self.slots.release()

    def reject(self, ip, kind, reason):
        db.add_event(self.database, ip, kind, reason)
        if kind == 'AUTH_REJECT':
            with self.lock:
                now = time.monotonic()
                while self.failures and now-self.failures[0] > 60:
                    self.failures.popleft()
                self.failures.append(now)
                if len(self.failures) == 5:
                    db.add_event(self.database, ip, 'AUTH_ALERT', 'Five authentication failures within 60 seconds')


class Handler(BaseHTTPRequestHandler):
    server_version = 'NetScope'
    sys_version = ''
    def log_message(self, *args):
        pass  # never log raw request lines, tokens or bodies

    def reply(self, status, data):
        body = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def reject(self, status, kind, reason):
        self.server.reject(self.client_address[0], kind, reason)
        self.reply(status, {'error': 'Unauthorized' if status == 401 else 'Invalid request'})

    def authenticate(self):
        headers = self.headers.get_all('Authorization', [])
        expected = 'Bearer ' + self.server.token
        if len(headers) != 1 or not hmac.compare_digest(headers[0].encode('utf-8'), expected.encode('utf-8')):
            # Drain a small declared body without interpreting it, so the 401 is delivered.
            length = self.headers.get('Content-Length', '')
            if length.isascii() and length.isdigit() and len(length) <= 5 and int(length) <= MAX_BODY and not self.headers.get('Transfer-Encoding'):
                self.rfile.read(int(length))
            self.reject(401, 'AUTH_REJECT', 'Missing or invalid credentials')
            return False
        return True

    def send_error(self, code, message=None, explain=None):
        # Generic errors even for malformed HTTP or unsupported methods.
        self.server.reject(self.client_address[0], 'INPUT_REJECT', 'Invalid HTTP request')
        self.reply(code, {'error': 'Invalid request'})

    def do_POST(self):
        self.handle_api('POST')

    def do_GET(self):
        self.handle_api('GET')

    def handle_api(self, method):
        try:
            if not self.authenticate():
                return
            route = urlsplit(self.path)
            if method == 'POST' and route.path == '/api/events' and not route.query:
                lengths = self.headers.get_all('Content-Length', [])
                if self.headers.get('Transfer-Encoding') or len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 5:
                    return self.reject(400, 'INPUT_REJECT', 'Invalid request length')
                length = int(lengths[0])
                if not 0 < length <= MAX_BODY or self.headers.get_content_type() != 'application/json':
                    return self.reject(400, 'INPUT_REJECT', 'Invalid content type or body size')
                try:
                    raw = self.rfile.read(length)
                    if len(raw) != length:
                        raise ValueError('incomplete body')
                    data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields)
                    source, kind, details = validate_event(data)
                except (ValueError, UnicodeError, RecursionError):
                    return self.reject(400, 'INPUT_REJECT', 'Event schema or field validation failed')
                # Reported source is restricted to loopback; remote network claims are not accepted.
                event_id = db.add_event(self.server.database, source, kind, details)
                self.reply(201, {'id': event_id})
            elif method == 'GET' and route.path == '/api/events':
                try:
                    filters = parse_qs(route.query, strict_parsing=True, keep_blank_values=True, max_num_fields=2)
                    if set(filters)-{'source_ip','event_type'} or any(len(v)!=1 for v in filters.values()):
                        raise ValueError('invalid filter')
                    ip = filters.get('source_ip',[''])[0]
                    kind = filters.get('event_type',[''])[0]
                    if ip:
                        ip = validate_ip(ip)
                    if kind and kind not in EVENT_TYPES:
                        raise ValueError('invalid type')
                except ValueError:
                    return self.reject(400, 'INPUT_REJECT', 'Invalid query filter')
                self.reply(200, {'events': db.read_events(self.server.database, ip, kind)})
            elif method == 'GET' and route.path == '/health' and not route.query:
                self.reply(200, {'status': 'ready'})
            else:
                self.server.reject(self.client_address[0], 'INPUT_REJECT', 'Unknown route')
                self.reply(404, {'error': 'Not found'})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            LOG.info('Local client disconnected or timed out')
        except Exception:
            LOG.exception('Internal collector failure')
            try:
                self.server.reject(self.client_address[0], 'SERVER_ERROR', 'Internal collector failure')
            except Exception:
                LOG.error('Could not persist internal failure')
            self.reply(500, {'error': 'Internal server error'})


def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--port', type=int, default=8443)
    p.add_argument('--db', default='security_log.db')
    p.add_argument('--cert-dir', default='certs')
    a = p.parse_args()
    logging.basicConfig(filename='collector.log', level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    with Collector(a.port, a.db, a.cert_dir, token_from_env()) as server:
        print(f'HTTPS collector: https://127.0.0.1:{server.server_port}')
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()

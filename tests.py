"""Integration tests: real TLS on localhost, temporary data and random credentials."""
import json
import os
from pathlib import Path
import secrets
import ssl
import socket
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
import agent
import collector
import db
from security import token_from_env, validate_event
from setup_lab import create_certificates

class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(); cls.root=Path(cls.temp.name)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.certs=cls.root/'certs'; cls.bad=cls.root/'other'
        create_certificates(cls.certs); create_certificates(cls.bad)
        cls.ca=cls.certs/'ca.pem'; cls.database=cls.root/'security_log.db'; cls.token=secrets.token_urlsafe(32)
        cls.server=collector.Collector(0,cls.database,cls.certs,cls.token)
        cls.port=cls.server.server_port
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True); cls.thread.start()
        cls.addClassCleanup(cls.server.server_close); cls.addClassCleanup(cls.thread.join,2); cls.addClassCleanup(cls.server.shutdown)

    def event(self, **kwargs):
        data={'source_ip':'127.0.0.1','event_type':'TCP_OK','details':'Test local event'}; data.update(kwargs); return data

    def call(self,path='/api/events',event=None,token=None,ca=None):
        return agent.request(self.port,ca or self.ca,self.token if token is None else token,path,event)

    def assert_status(self,status, **kwargs):
        with self.assertRaises(HTTPError) as e:self.call(**kwargs)
        self.assertEqual(e.exception.code,status)
        body=json.loads(e.exception.read()); self.assertNotIn('Traceback',str(body)); return body

    def test_01_valid_event_and_verified_tls(self):
        status,data=agent.check_connection(self.port,self.ca,self.token)
        self.assertEqual(status,201); self.assertIsInstance(data['id'],int)
        self.assertTrue(db.read_events(self.database,event_type='TCP_OK'))

    def test_02_untrusted_ca_rejected(self):
        with self.assertRaises(URLError) as e:self.call(ca=self.bad/'ca.pem')
        self.assertIsInstance(e.exception.reason,ssl.SSLCertVerificationError)

    def test_02b_wrong_hostname_rejected(self):
        context=ssl.create_default_context(cafile=str(self.ca))
        with socket.create_connection(('127.0.0.1',self.port),timeout=2) as sock:
            with self.assertRaises(ssl.SSLCertVerificationError):
                with context.wrap_socket(sock,server_hostname='wrong.local'):
                    pass

    def test_03_wrong_token_and_rejection_logged(self):
        self.assertEqual(self.assert_status(401,event=self.event(),token='wrong'),{'error':'Unauthorized'})
        self.assertTrue(db.read_events(self.database,event_type='AUTH_REJECT'))

    def test_04_env_token(self):
        with patch.dict(os.environ,{'NETSCOPE_TOKEN':self.token}):self.assertEqual(token_from_env(),self.token)
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(ValueError):token_from_env()

    def test_05_all_event_fields_validated(self):
        for event in [self.event(source_ip='bad'),self.event(source_ip='8.8.8.8'),self.event(event_type='unknown'),self.event(details=''),self.event(details='x'*201),self.event(details='line\nnew'),self.event(extra=True),{'source_ip':'127.0.0.1'},self.event(details=42)]:
            with self.subTest(event=event):self.assert_status(400,event=event)
        self.assertTrue(db.read_events(self.database,event_type='INPUT_REJECT'))

    def test_06_parameterized_sql(self):
        literal="O'Brien; SELECT text"
        self.assertEqual(self.call(event=self.event(details=literal))[0],201)
        self.assertTrue(any(r[4]==literal for r in db.read_events(self.database)))
        self.assertEqual(db.read_events(self.database,source_ip='not an IP'),[])

    def test_07_generic_error_no_stacktrace(self):
        with self.assertLogs('netscope',level='ERROR') as logs:
            with patch('collector.db.read_events',side_effect=sqlite3.OperationalError('PRIVATE_INTERNAL_TEST')):
                body=self.assert_status(500)
        self.assertTrue(any('PRIVATE_INTERNAL_TEST' in item for item in logs.output))
        self.assertEqual(body,{'error':'Internal server error'}); self.assertNotIn('PRIVATE_INTERNAL_TEST',str(body))
        self.assertTrue(db.read_events(self.database,event_type='SERVER_ERROR'))

    def test_08_filter_and_rest(self):
        self.assertEqual(self.call(path='/api/events?event_type=TCP_OK')[0],200)
        self.assert_status(400,path='/api/events?source_ip=not-an-ip')
        self.assert_status(404,path='/unknown')

    def test_09_threshold_alert(self):
        with self.server.lock:self.server.failures.clear()
        for _ in range(5):self.assert_status(401,token='incorrect')
        self.assertTrue(db.read_events(self.database,event_type='AUTH_ALERT'))

    def test_10_transaction_rollback(self):
        with sqlite3.connect(self.database) as conn:
            before=conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            try:
                with conn:
                    conn.execute('INSERT INTO events(timestamp,source_ip,event_type,details) VALUES (?,?,?,?)',('now','127.0.0.1','TCP_OK','rollback'))
                    conn.execute('INSERT INTO events(timestamp) VALUES (?)',('now',))
            except sqlite3.IntegrityError:pass
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM events').fetchone()[0],before)

if __name__=='__main__':unittest.main(verbosity=2)

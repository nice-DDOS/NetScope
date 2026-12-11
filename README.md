# NetScope Secure — NEPR305 learning prototype

A separate local-only successor to NetScope. The original repository is not changed. This version focuses on the Secure Network Monitoring assignment (Lectures 8–13), not on external IP intelligence or scanning.

## Quick start (Windows PowerShell / CMD, Python 3.10+)

Extract the ZIP, open a terminal inside the extracted folder, and run:

```text
python -m pip install -r requirements.txt
python run.py
```

The launcher creates a local CA and server certificate, a random shared token in the process environment, an ephemeral loopback HTTPS port, a collector thread and a Tkinter dashboard. It does not contact an external service. Data and private keys are saved in `local_data/` (not included in the ZIP). Close the window to stop the collector. Certificates expire after 30 days; when expired, close the program and regenerate the local certificates in a new folder or remove only the locally generated `local_data/certs` folder. Keep the database if needed.

## Demonstration

1. Open the dashboard. The status should report verified TLS.
2. Choose **Run local check** to perform a real authenticated HTTPS health check and store an event. **Start monitoring** repeats this periodically (about every 5 seconds).
3. Filter by `127.0.0.1` or `TCP_OK`, and export the displayed records as CSV.
4. Run `python tests.py` in a separate terminal. Tests use independent temporary certificates, credentials, database and a random loopback port, not the dashboard database.
5. Switch language and appearance. The Tkinter interface uses a worker thread, queue and `after()` to avoid blocking on network requests.

### Optional packet monitoring (Lecture 8)

```text
python -m pip install -r requirements-optional.txt
```

The **Capture loopback** button uses Scapy, a fixed local loopback interface, a BPF IP filter, `store=False`, a 3-second timeout and a 100-packet maximum. **Import own PCAP** parses up to 100 packets from your own loopback capture. Only source/destination loopback IPs, protocol and length are submitted; no payload is saved. This requires compatible Scapy/capture support on your operating system. If unavailable, use the standard HTTPS monitoring demo. This optional feature was not run in the development environment because Scapy is not installed there. It is not a full IDS or a general network sniffer.

## Independent component mode (optional)

The ordinary `run.py` launcher is easiest. For a separate agent and collector, first run `python setup_lab.py` and `python setup_lab.py --token`; set the generated value in the `NETSCOPE_TOKEN` environment variable of each local terminal (do not put it into source or share it). Then run `python collector.py` in one terminal and `python agent.py` or `python main.py` in the other. Default port: 8443; default database: `security_log.db`. The certificate trust is limited to the local lab CA, not the operating-system trust store. The collector binds only to `127.0.0.1`. The GUI authenticates read requests too.

## Security checklist and tests

| Form requirement | Code | Evidence |
|---|---|---|
| Agent verifies collector certificate | `agent.py`, `setup_lab.py` | valid CA accepted; wrong CA and hostname rejected |
| Shared token checked by collector | `collector.py` | wrong token returns 401 |
| Token from environment | `security.py`, `run.py` | missing token rejected; random value read from env |
| Parameterised SQL | `db.py` | text stays literal; SQL values bound with `?` |
| Every event and filter field validated | `security.py`, `collector.py` | invalid type, length, IP, extra/missing fields and invalid filters rejected |
| No stack traces to client | `collector.py` | forced database error returns generic 500; detailed server log only |
| Rejected input logged | `collector.py`, `db.py` | AUTH_REJECT and INPUT_REJECT rows recorded |

## Course mapping

- Lecture 8: optional Scapy metadata capture/PCAP filtering; bounded queue and background processing.
- Lecture 9: simple signature/threshold rule, five authentication failures in 60 seconds (local demo rule; not a claim of intrusion).
- Lecture 10: Python ssl, TLS 1.2 minimum, verified server certificate and hostname, lab CA; token identifies authorized agent.
- Lecture 11: SQLite `events` table (`id`, `timestamp`, `source_ip`, `event_type`, `details`), DB-API, transactions, filtering, CSV.
- Lecture 12: allow-list validation, parameterized queries, environment variable, generic errors, server logs and fail-closed behavior.
- Lecture 13: Tkinter Treeview, background worker, queue, `after()`, HTTPS JSON REST-style GET and POST, HTTP status codes.

## Limitations / design choices

Local educational prototype, not production security software. A shared token does not distinguish different agents and an authenticated agent can report inaccurate events. Local access to database or keys must be controlled by OS permissions; database is not encrypted or tamper-proof. Logs contain bounded event descriptions, not raw network payloads or tokens. Dashboard counters are for the newest 500 records. GUI intentionally exposes read/export, not deletion or editing of security evidence. No full CRUD API, no public deployment. Offline/loopback packet capture is optional and unverified in the development environment. An unavailable collector cannot store its own connection-failure event; GUI reports the failure. The original assignment's detailed rubric beyond the supplied form and lecture files was not available. Verify requirements and run on your own machine before submission.

## Academic ownership

This is an AI-assisted learning implementation. Read and understand every module, run and repeat the tests yourself, and make your own changes and report. Disclose AI assistance truthfully in the form. Do not claim independent authorship or unperformed Windows/packet-capture tests. Use `DEFENCE_AR.md` to practise explaining the design, not as a substitute for understanding.

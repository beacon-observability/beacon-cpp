# SPDX-License-Identifier: Apache-2.0
"""Exercise the C++ client over real loopback connections without OTel Logs."""

import gzip
import json
import os
import ssl
import socket
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from google.protobuf.json_format import Parse
from receiver import Receiver

probe, mode, protoc, refresh = sys.argv[1:5]
root = Path(__file__).resolve().parents[1]
vectors = root / "test-vectors/security-wire-v1"
temp = tempfile.TemporaryDirectory()
work = Path(temp.name)
args = [protoc, "-I", root / "proto", f"--python_out={work}"]
if mode == "grpc":
    args.extend([f"--grpc_out={work}", f"--plugin=protoc-gen-grpc={shutil.which('grpc_python_plugin')}"])
subprocess.run([*args, *sorted((root / "proto/beacon/security/v1").glob("*.proto"))], check=True)
sys.path.insert(0, str(work))
from beacon.security.v1 import export_pb2 as pb

if mode == "grpc":
    import grpc
    from beacon.security.v1 import export_pb2_grpc as rpc

paths = ("/v1/security/findings", "/v1/security/sbom/snapshots")
types = (pb.ExportFindingsRequest, pb.PublishSbomRequest)
responses = (pb.ExportFindingsResponse, pb.PublishSbomResponse)


class Plan:
    def __init__(self, action="ok"):
        self.action = action
        self.receiver = Receiver()
        self.calls = [[], []]
        self.unblock = threading.Event()

    def handle(self, signal, request, metadata):
        assert metadata["authorization"] == "Bearer synthetic+test,ok"
        calls = self.calls[signal]
        calls.append((request, time.monotonic()))
        response = responses[signal]()
        if self.action == "vectors":
            rejected = self.receiver.receive(request)
            for key in rejected:
                response.partial_success.rejected.add(event_id=key, code="invalid_event")
            if rejected:
                response.partial_success.rejected_events = len(rejected)
            return "ok", response
        assert b"private-value" not in request.SerializeToString()
        if self.action == "rescan":
            if not signal:
                time.sleep(1.5)
            elif len(calls) > 1:
                time.sleep(2)
                return "ok", response
        if signal:
            if self.action == "stall":
                assert self.unblock.wait(2)
            assert not self.receiver.receive(request)
            return "ok", response
        self.unblock.set()
        if self.action == "watermark":
            time.sleep(.35 if len(calls) == 1 else 1.3)
        if self.action in ("cancel", "headers"):
            time.sleep(0.6)
        if len(calls) == 1 or self.action == "unavailable":
            if self.action in ("partial", "bad"):
                response.partial_success.rejected_events = 2
                response.partial_success.retry_after_ms = 60
                for i in range(2):
                    response.partial_success.rejected.add(
                        event_id=request.findings[i if self.action == "partial" else 0].event_id,
                        retryable=i == 0)
            return self.action, response
        return "ok", response


@contextmanager
def http_server(plan, secure):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            signal = paths.index(self.path)
            assert self.headers["Accept"] == self.headers["Content-Type"] == "application/x-protobuf"
            assert self.headers["User-Agent"].startswith("beacon-cpp/")
            data = self.rfile.read(int(self.headers["Content-Length"]))
            if plan.action == "plain":
                assert not self.headers.get("Content-Encoding")
            else:
                assert self.headers["Content-Encoding"] == "gzip"
                data = gzip.decompress(data)
            action, reply = plan.handle(signal, types[signal].FromString(data), self.headers)
            status = {"quota": 429, "busy": 503, "split": 413, "permanent": 400,
                      "empty": 204, "unavailable": 503, "backoff": 503}.get(action, 200)
            self.send_response(status)
            if action in ("quota", "busy", "backoff", "split"):
                self.send_header("Retry-After", "1")
            media = "text/plain" if action == "media" else "application/x-protobuf"
            self.send_header("Content-Type", media)
            body = reply.SerializeToString()
            if action == "oversize":
                body = gzip.compress(bytes(1048577))
                self.send_header("Content-Encoding", "gzip")
            if action == "trickle":
                body = b"\x0a\x00" * 100
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                if action == "trickle":
                    for byte in body:
                        self.wfile.write(bytes([byte]))
                        time.sleep(.02)
                else:
                    self.wfile.write(body)
            except OSError:
                pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        if secure:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(work/"cert", work/"key")
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(work/"cert")
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, args=(.01,))
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def grpc_server(plan, secure):
    class Service(rpc.SecurityExportServiceServicer):
        def run(self, signal, request, context):
            assert 0 < context.time_remaining() < 11
            action, result = plan.handle(signal, request, dict(context.invocation_metadata()))
            if action == "compress":
                context.set_compression(grpc.Compression.Gzip)
                result.partial_success.error_message = "warning"*400
            if action in ("split", "quota"):
                context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED,
                              "too_large" if action == "split" else "quota")
            if action in ("busy", "unavailable", "backoff"):
                if action in ("busy", "backoff"):
                    context.send_initial_metadata((("retry-after", "1"),))
                context.abort(grpc.StatusCode.UNAVAILABLE, "unavailable")
            if action == "permanent":
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "invalid")
            return result

        def ExportFindings(self, request, context):
            return self.run(0, request, context)

        def PublishSbom(self, request, context):
            return self.run(1, request, context)

    with ThreadPoolExecutor(max_workers=4) as pool:
        server = grpc.server(pool)
        rpc.add_SecurityExportServiceServicer_to_server(Service(), server)
        if secure:
            cert = (work/"cert").read_bytes()
            creds = grpc.ssl_server_credentials([((work/"key").read_bytes(), cert)], cert, True)
            port = server.add_secure_port("127.0.0.1:0", creds)
        else:
            port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        try:
            yield port
        finally:
            server.stop(0).wait()


def environment(port, secure=False, **settings):
    env = {k: v for k, v in os.environ.items() if not k.startswith("BEACON_SECURITY_")}
    env["OTEL_LOGS_EXPORTER"] = "none"
    env["BEACON_SECURITY_ENABLED"] = "true"
    config = dict(MODE=mode, ENDPOINT=f"http{'s' if secure else ''}://127.0.0.1:{port}",
                  HEADERS="Authorization=Bearer%20synthetic+test%2Cok",
                  RETRY_INITIAL_BACKOFF_MS=5, RETRY_MAX_ATTEMPTS=3)
    if secure:
        config.update(TLS_CA_FILE=work/"cert", TLS_CERT_FILE=work/"cert", TLS_KEY_FILE=work/"key")
    config.update(settings)
    env.update({"BEACON_SECURITY_EXPORTER_"+k: str(v) for k, v in config.items()})
    return env


server = grpc_server if mode == "grpc" else http_server


def fixtures():
    plan = Plan("vectors")
    with server(plan, False) as port, subprocess.Popen(
            [probe, "vectors"], env=environment(port), text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        def send(name, rejected):
            folder = vectors/name
            print(folder, file=p.stdin, flush=True)
            assert p.stdout.readline().strip() == ":".join([str(len(rejected)), *rejected]), name
            signal = int(name.startswith("sbom"))
            request = plan.calls[signal][-1][0]
            request.DiscardUnknownFields()
            assert request == Parse((folder/"request.json").read_text(), types[signal]()), name

        for v in json.loads((vectors/"manifest.json").read_text())["vectors"]:
            plan.receiver = Receiver()
            expected = json.loads((vectors/v["name"]/"response.json").read_text())
            send(v["name"], [e["event_id"] for e in expected.get("partial_success", {}).get("rejected", [])])
        for scenario in json.loads((vectors/"receiver-scenarios.json").read_text())["scenarios"]:
            plan.receiver = Receiver()
            for step in scenario["steps"]:
                expect = step["expect"]
                send(step["request"], expect["rejected_event_ids"])
                assert plan.receiver.inventory == expect["inventory"], scenario["name"]
                assert sorted(plan.receiver.findings) == expect["finding_event_ids"]
        p.stdin.close()
        assert p.wait(timeout=3) == 0


def run(action, expected, *, secure=False, sbom=False, command="normal", **settings):
    print(mode, action, command, flush=True)
    plan = Plan(action)
    with server(plan, secure) as port:
        env = environment(port, secure, **settings)
        env["BEACON_SECURITY_SBOM_ENABLED"] = str(sbom).lower()
        start = time.monotonic()
        output = subprocess.check_output([probe, command], env=env, timeout=8, text=True).split()
        elapsed = time.monotonic() - start
        counts = tuple(map(int, output[:8]))
        assert counts[:4] == expected and counts[7] == 0, (action, counts)
        if sbom:
            assert counts[4] > 0 and counts[5:7] == (0, 1), counts
        calls = plan.calls[0]
        assert calls
        if action == "ok":
            request = calls[0][0]
            first, second, third = request.findings
            assert first.trace.trace_id == output[8] and first.trace.span_id == output[9]
            assert first.trace.trace_flags == int(output[10])
            assert not second.HasField("trace") and first.finding_id == second.finding_id
            assert len({f.event_id for f in request.findings}) == 3
            assert first.attack_evidence.status == "unknown" and third.attack_evidence.status == "suspected"
            assert first.evidence.sources[0].HasField("value_length")
            assert request.context.scope.attributes[0].value.bool_value
            assert any(a.key == "count" and a.value.int_value == 41 for a in request.context.resource.attributes)
            assert plan.receiver.inventory["instance_id"] == first.instance_id
        if action == "partial":
            assert len(calls) == 2 and list(calls[1][0].findings) == [calls[0][0].findings[0]]
            assert calls[1][1] - calls[0][1] >= .055
        elif action == "split" and expected == failure:
            assert len(calls) == 1
        elif action == "split":
            if mode == "http":
                assert calls[1][1] - calls[0][1] >= .95
            assert [len(r.findings) for r, _ in calls] == [3, 1, 2]
            assert [f for r, _ in calls[1:] for f in r.findings] == list(calls[0][0].findings)
        elif action in ("busy", "quota"):
            assert len(calls) == 2 and calls[0][0] == calls[1][0]
            if mode == "http" or action == "busy":
                assert calls[1][1] - calls[0][1] >= .95
        elif action == "unavailable":
            assert len(calls) == 3
        elif action == "watermark":
            assert [len(r.findings) for r, _ in calls] == [3, 1]
        elif action == "plain":
            assert [len(r.findings) for r, _ in calls] == [2, 1]
        else:
            assert len(calls) == 1
        if action in ("cancel", "trickle", "headers", "backoff"):
            assert elapsed < .5, elapsed


subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                "-out", work/"cert", "-keyout", work/"key"], stderr=subprocess.DEVNULL, check=True)
if len(sys.argv) == 6:
    # Exercise the installed consumer with synthetic data and no external receiver.
    plan = Plan("vectors")
    with server(plan, True) as port:
        env = environment(port, True)
        env["BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS"] = "10"
        output = subprocess.check_output([sys.argv[5]], env=env, text=True, timeout=6)
        assert "findings_accepted=1 parts_accepted=1" in output, output
        assert len(plan.receiver.findings) == 1
        finding = next(iter(plan.receiver.findings.values()))
        assert finding["instance_id"] == plan.receiver.inventory["instance_id"]
        assert finding["trace"]["span_id"] and finding["trace"]["trace_id"]
        assert "synthetic.txt" not in str(finding)
        print("Installed consumer delivered both signals over", mode)
    sys.exit(0)

fixtures()
success, failure = (3, 3, 0, 0), (3, 0, 3, 0)
run("ok", success, secure=True, sbom=True)

plan = Plan("rescan")
with server(plan, False) as port:
    env = environment(port)
    env["BEACON_SECURITY_SBOM_REFRESH_SECONDS"] = "1"
    env["BEACON_SECURITY_SBOM_RESEND_INTERVAL_SECONDS"] = "1"
    output = subprocess.check_output([probe, "rescan"], env=env, text=True, timeout=6)
    assert output.startswith("3 3 0 0 1 1 "), output
    assert len(plan.calls[1]) == 2

# A TLS peer accepting TCP without completing the handshake cannot consume
# more than the operation budget or trigger a late plaintext fallback.
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    env = environment(listener.getsockname()[1], True, RETRY_MAX_ELAPSED_MS=120)
    env["BEACON_SECURITY_SBOM_ENABLED"] = "false"
    start = time.monotonic()
    result = subprocess.check_output([probe], env=env, timeout=2, text=True)
    assert result.startswith("3 0 3 0 ") and time.monotonic() - start < .6
with server(Plan(), True) as port:
    env = environment(port, True, RETRY_MAX_ATTEMPTS=1)
    env["BEACON_SECURITY_SBOM_ENABLED"] = "false"
    del env["BEACON_SECURITY_EXPORTER_TLS_CERT_FILE"], env["BEACON_SECURITY_EXPORTER_TLS_KEY_FILE"]
    result = subprocess.check_output([probe], env=env, timeout=2, text=True)
    assert result.startswith("3 0 3 0 "), result
run("plain", success, COMPRESSION="none", BATCH_MAX_EVENTS=2)
run("stall", success, sbom=True)
run("partial", (3, 2, 1, 0))
run("priority", (8, 8, 0, 1), command="priority", QUEUE_SIZE=8)
run("headers", failure, RETRY_MAX_ELAPSED_MS=130, TIMEOUT_MS=130, RETRY_MAX_ATTEMPTS=1)
if mode == "grpc":
    run("compress", success)
run("bad", failure)
run("permanent", failure)
run("split", success)
run("split", failure, RETRY_MAX_ATTEMPTS=1)
if mode == "http":
    run("split", failure, RETRY_MAX_ELAPSED_MS=600)
run("quota", success)
run("busy", success)
run("unavailable", failure)
run("watermark", (4, 3, 1, 0), command="watermark", BATCH_FLUSH_INTERVAL_MS=20)
run("backoff", failure, command="cancel")
run("cancel", failure, command="cancel")
run("cancel", (8, 0, 8, 95), command="pressure", QUEUE_SIZE=8)
if mode == "http":
    for case in ("empty", "media", "oversize"):
        run(case, failure)
    run("trickle", failure, RETRY_MAX_ELAPSED_MS=130)
else:
    from gateway import Gateway

    for media in ("Application/Grpc", "application/GRPC+PROTO"):
        with Gateway(200, media) as gateway:
            env = environment(gateway.server_address[1])
            env["BEACON_SECURITY_SBOM_ENABLED"] = "false"
            output = subprocess.check_output([probe], env=env, timeout=5, text=True)
            assert output.startswith("3 3 0 0 "), output

    for status in (429, 503):
        with Gateway(status) as gateway:
            env = environment(gateway.server_address[1], RETRY_MAX_ATTEMPTS=2)
            env["BEACON_SECURITY_SBOM_ENABLED"] = "false"
            output = subprocess.check_output([probe], env=env, timeout=5, text=True)
            assert output.startswith("3 0 3 0 "), output
            assert len(gateway.times) == 2 and gateway.times[1] - gateway.times[0] >= .95, (status, gateway.times)

plan = Plan()
with server(plan, False) as port:
    env = environment(port, BATCH_MAX_BYTES=660)
    env["BEACON_SECURITY_SBOM_REFRESH_SECONDS"] = "1"
    fields = subprocess.check_output([refresh, "synthetic-refresh"], env=env, text=True, timeout=10).split()
    parts = [req.snapshot for req, _ in plan.calls[1]]
    assert len(parts) > 2 and {p.collection_id for p in parts} == set(fields[1:3])
    assert len(parts) == len({p.event_id for p in parts})
    times = [{p.time_unix_nano for p in parts if p.collection_id == ident} for ident in fields[1:3]]
    assert all(len(group) == 1 for group in times) and min(times[0]) < min(times[1])
    assert all(req.ByteSize() <= 660 for req, _ in plan.calls[1])
    assert any(d.name == "libbeacon_test_image.so" for p in parts for d in p.dependencies)
    final = plan.receiver.inventory
    assert final["collection_id"] == fields[2] and final["snapshot_hash"] == fields[4]
    assert all(d["name"] != "libbeacon_test_image.so" for d in final["dependencies"])

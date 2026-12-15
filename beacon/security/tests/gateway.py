# SPDX-License-Identifier: Apache-2.0
"""Minimal HTTP/2 gateway for gRPC media types and retryable statuses."""

import socketserver
import threading
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived, StreamEnded


class Gateway(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, status, media=None):
        self.media = media
        super().__init__(("127.0.0.1", 0), Handler)
        self.status = str(status)
        self.times = []

    def __enter__(self):
        threading.Thread(target=self.serve_forever, args=(.01,), daemon=True).start()
        return self

    def __exit__(self, *_):
        self.shutdown()
        self.server_close()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = H2Connection(H2Configuration(client_side=False))
        conn.initiate_connection()
        self.request.sendall(conn.data_to_send())
        while data := self.request.recv(65536):
            for event in conn.receive_data(data):
                if isinstance(event, RequestReceived):
                    headers = dict(event.headers)
                    assert headers[b":path"].endswith(b"/ExportFindings")
                    assert headers[b"grpc-encoding"] == b"gzip"
                    assert b"grpc-timeout" in headers
                if isinstance(event, StreamEnded):
                    self.server.times.append(time.monotonic())
                    if self.server.media:
                        conn.send_headers(event.stream_id, [
                            (":status", "200"), ("content-type", self.server.media)])
                        conn.send_data(event.stream_id, bytes(5))
                        conn.send_headers(event.stream_id, [("grpc-status", "0")], end_stream=True)
                        continue
                    conn.send_headers(event.stream_id, [
                        (":status", self.server.status), ("retry-after", "1"),
                        ("content-length", "0")], end_stream=True)
            self.request.sendall(conn.data_to_send())

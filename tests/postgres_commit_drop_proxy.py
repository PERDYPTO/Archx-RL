"""One-connection loopback-only PostgreSQL commit-response fault injector.

This intentionally forwards a COMMIT and suppresses its entire server response,
then closes the client connection after the server reports ReadyForQuery. It is
for the public synthetic account only, without TLS, never real credentials.
It is not a multi-node partition, secure proxy or production network component.
"""
import select
import socket
import threading
import time


class CommitDropProxy:
    def __init__(self, database_port):
        self.database_port = database_port
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.outcome = 'not_started'
        self.thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, kind, value, traceback):
        self.thread.join(15)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError('synthetic proxy did not finish')
        if kind is None and self.outcome != 'commit_response_dropped':
            raise AssertionError('synthetic commit response was not dropped')

    def _run(self):
        try:
            self.listener.settimeout(10)
            with self.listener.accept()[0] as client, socket.create_connection(
                    ('127.0.0.1', self.database_port), timeout=5) as server:
                client.settimeout(3)
                server.settimeout(3)
                # Each stream is buffered into complete protocol frames. The
                # initial client startup packet is untyped; subsequent frames
                # have a type byte and length. TLS must be disabled by the test.
                pending_client, pending_server = b'', b''
                initial, dropping = True, False
                deadline = time.monotonic() + 12
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([client, server], [], [], 0.5)
                    for source in ready:
                        chunk = source.recv(65536)
                        if not chunk: return
                        if source is client:
                            pending_client += chunk
                            while True:
                                offset = 0 if initial else 1
                                if len(pending_client) < offset + 4: break
                                length = int.from_bytes(pending_client[offset:offset + 4], 'big')
                                if length < 4 or length > 1048576: return
                                total = offset + length
                                if len(pending_client) < total: break
                                frame, pending_client = pending_client[:total], pending_client[total:]
                                if not initial and frame[:1] == b'Q' and frame[5:] == b'COMMIT\x00':
                                    dropping = True
                                initial = False
                                server.sendall(frame)
                        else:
                            pending_server += chunk
                            while len(pending_server) >= 5:
                                length = int.from_bytes(pending_server[1:5], 'big')
                                if length < 4 or length > 1048576: return
                                total = 1 + length
                                if len(pending_server) < total: break
                                frame, pending_server = pending_server[:total], pending_server[total:]
                                if dropping:
                                    if frame[:1] == b'Z':
                                        self.outcome = 'commit_response_dropped'
                                        return
                                else:
                                    client.sendall(frame)
        except (OSError, ValueError):
            self.outcome = 'transport_error'

"""Controlled loopback CONNECT faults for the Turnstile adapter.

No provider requests, tokens or secrets are sent through this proxy. It never
establishes the tunnel. It proves adapter behavior for a real socket timeout
and connection close, not for a real Cloudflare outage.
"""
import http.client
import socket
import threading


class ControlledFaultOpener:
    def __init__(self, mode):
        if mode not in ('timeout', 'close'):
            raise ValueError('Unknown synthetic transport fault')
        self.mode = mode
        self.fault_observed = False

    def open(self, request, timeout):
        stop, accepted = threading.Event(), threading.Event()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(1)
        port = listener.getsockname()[1]
        def serve():
            try:
                with listener:
                    while not stop.is_set():
                        try:
                            conn, _ = listener.accept()
                        except socket.timeout:
                            continue
                        with conn:
                            accepted.set()
                            if self.mode == 'timeout': stop.wait(timeout + 2)
                        return
            except OSError:
                return
        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        # The connection always goes to loopback; the CONNECT never succeeds,
        # so the request body cannot leave the process. Ignore ambient proxies.
        connection = http.client.HTTPSConnection('127.0.0.1', port, timeout=timeout)
        connection.set_tunnel('challenges.cloudflare.com', 443)
        try:
            connection.request('POST', '/turnstile/v0/siteverify', body=request.data)
            return connection.getresponse()
        except (OSError, ValueError) as exc:
            self.fault_observed = accepted.is_set() and (
                isinstance(exc, (TimeoutError, socket.timeout)) if self.mode == 'timeout' else True)
            raise
        finally:
            connection.close()
            stop.set()
            worker.join(timeout=3)
            listener.close()

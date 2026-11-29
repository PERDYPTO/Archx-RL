"""Bounded connection admission for the private HTTP demonstration.

This is not a production HTTP server: limits are local to one process, and
socket deadlines cannot cancel a stalled application or external dependency.
"""
import math
import socket
import threading
import time
from http.server import ThreadingHTTPServer


class BoundedDemoServer(ThreadingHTTPServer):
    # Threads that are still in application code must not hold shutdown forever.
    daemon_threads = True
    request_queue_size = 64  # OS may apply its own lower backlog limit

    def __init__(self, address, handler, *, max_connections=32,
                 connection_rate=25.0, connection_burst=50, connection_deadline=15.0,
                 clock=time.monotonic):
        if (type(max_connections) is not int or not 1 <= max_connections <= 1024 or
            type(connection_burst) is not int or not 1 <= connection_burst <= 100000 or
            type(connection_rate) not in (int, float) or not math.isfinite(connection_rate) or not 0 < connection_rate <= 100000 or
            type(connection_deadline) not in (int, float) or not math.isfinite(connection_deadline) or not 0 < connection_deadline <= 300):
            raise ValueError('Invalid connection admission configuration')
        self.max_connections = max_connections
        self.connection_rate = connection_rate
        self.connection_burst = connection_burst
        self.connection_deadline = connection_deadline
        if not callable(clock):
            raise ValueError('Invalid connection clock')
        self.clock = clock
        self.lock = threading.Lock()
        self.active = {}  # accepted socket -> absolute monotonic deadline
        self.tokens = float(connection_burst)
        try:
            now = self._read_clock()
        except ValueError:
            raise ValueError('Invalid connection clock') from None
        self.last_refill = self.last_clock = now
        super().__init__(address, handler)

    def _read_clock(self):
        try:
            sample = self.clock()
            if type(sample) not in (int, float):
                raise ValueError()
            now = float(sample)
            if (not math.isfinite(now) or not math.isfinite(now + self.connection_deadline)
                    or now + self.connection_deadline <= now):
                raise ValueError()
            return now
        except Exception:
            raise ValueError('Invalid connection clock') from None

    def _sample_locked(self):
        """Return a nondecreasing finite clock sample, or None on failure."""
        try:
            now = self._read_clock()
            if now < self.last_clock:
                return None
            self.last_clock = now
            return now
        except ValueError:
            return None

    def _shutdown_active_locked(self):
        for sock in self.active:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def process_request(self, request, client_address):
        # Runs in the accept loop: charge every accepted connection, regardless
        # of path/method, including attempts rejected due to concurrency.
        with self.lock:
            now = self._sample_locked()
            if now is None:
                # An invalid clock cannot establish refill or socket deadlines.
                # Shut down active sockets and reject new connections instead
                # of silently refilling or losing deadline enforcement.
                self._shutdown_active_locked()
                allowed = False
            else:
                elapsed = now - self.last_refill
                self.tokens = min(self.connection_burst, self.tokens + elapsed * self.connection_rate)
                self.last_refill = now
                allowed = self.tokens >= 1
                if allowed:
                    self.tokens -= 1
                    allowed = len(self.active) < self.max_connections
                if allowed:
                    self.active[request] = now + self.connection_deadline
        if not allowed:
            # Do not block the accept loop sending an overload response to a
            # potentially slow client. Rejected connections are simply closed.
            self.shutdown_request(request)
            return
        try:
            request.settimeout(min(10.0, self.connection_deadline))
            super().process_request(request, client_address)
        except BaseException:
            with self.lock:
                self.active.pop(request, None)
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.lock:
                self.active.pop(request, None)

    def service_actions(self):
        # A single accept-loop sweep enforces an absolute socket deadline, even
        # for a client sending bytes just before each idle timeout. It does not
        # terminate application code or cancel an outbound provider request.
        with self.lock:
            now = self._sample_locked()
            if now is None:
                self._shutdown_active_locked()
                return
            overdue = [sock for sock, deadline in self.active.items() if deadline <= now]
            for sock in overdue:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def handle_error(self, request, client_address):
        # Avoid printing attacker-supplied paths, headers or raw body data.
        pass

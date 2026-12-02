# Bounded Linux ingress component

`archx_wsgi.ingress.serve_bounded_unix` and `nginx_config` form a narrowly supported **single-process ingress component**, not a complete production application or a claim that the demo is deployable. A host still needs its own authenticated principal, authorization, gate integration, TLS certificate management, secret custody, persistence/recovery, monitoring, patching, privacy policy, and an independently reviewed application. Never route the demo, simulation, diagnostic or development example endpoints in production. No client-supplied signal is authentication. The independent [deployment status](Deployment.md) still applies.

## Exact trust boundary

Use Linux, one non-root origin UID and a **different, dedicated non-root proxy UID**. Only the proxy UID, origin UID, root and processes able to modify their code, socket ancestors or data are trusted. Any process with the proxy UID can impersonate nginx and forge a peer; `SO_PEERCRED` verifies an OS UID, not an executable. A malicious origin UID or root can bypass the boundary. Do not share these UIDs with untrusted workloads. Do not put another proxy in front of nginx or trust arbitrary incoming forwarding headers; nginx overwrites the client `X-Forwarded-For` with the immediate TCP peer, and the origin must use WSGI `REMOTE_ADDR`, never a client header, as the peer. IPv4 only. The origin must not expose another TCP or Unix listener.

Create an operator-controlled socket parent owned by the origin UID, group-owned by a non-root socket group containing both processes, mode **0710**, with trusted non-symlink ancestors. The origin creates a group-owned mode-0660 socket and accepts only the configured proxy UID using `SO_PEERCRED`. Group membership permits the filesystem connect but does not bypass that UID check. Existing paths, unsafe modes and concurrent instances are refused; after a crash, an operator must confirm the origin has stopped before inspecting and removing a stale socket. Run the origin in a fresh non-root process with no other threads. The legacy `serve_unix` mode with no proxy UID is **not** this component and trusts all same-UID peers.

A host constructs `ProtectedApplication` with real authentication/authorization callbacks and no more than four in-flight permits, then invokes:

```python
from archx_wsgi.ingress import serve_bounded_unix
serve_bounded_unix(host_application, '/private/origin/service.sock',
                   proxy_uid=dedicated_proxy_uid, socket_gid=socket_group_gid)
```

Install `archx-wsgi` with its Linux `bounded-ingress` extra (Waitress **3.0.2** is pinned); review advisories and retest before updating it. This source-level component depends on Waitress private channel/dispatcher behavior, not a stable upstream extension API. It must not be used if that exact version is unavailable or its assumptions cannot be maintained. No release package version has been declared.

Render nginx configuration with `nginx_config(socket_path=..., certificate=..., private_key=..., port=...)`, place it under a private nginx working directory, verify it using `nginx -t`, and run nginx as the dedicated proxy UID. The default listen address is loopback; `public=True` is explicit opt-in and only appropriate after the operator has established the required network, certificate and host-application security. Certificate files and parent directories must be controlled by the operator and accessible only as required. Use only this rendered single-worker config and the specified Unix origin; changing forwarding, listener, workers, UIDs or topology invalidates the tested trust boundary. There are no production instructions for exposing the demo.

## Bounds and limitations

The component sets nginx worker connections 256, backlog 32, 8 KiB request-body and bounded header buffers, global per-worker rate and active-request zones, buffering, and idle timeouts. Waitress has four workers, at most 16 pending dispatcher tasks, 64 channels, backlog 32 and 8 KiB request header/body limits. The WSGI wrapper limits application responses to 64 KiB and response headers to 16 KiB/100 fields, including bytes sent through WSGI `write()`. An oversized response is interrupted; earlier output or business operations cannot be rolled back. The server must close response iterables, as required by WSGI. Unexpected errors may appear in nginx, Waitress or host logs; the host must prevent sensitive data in URLs, headers, bodies, traces and exception text.

These are **specific bounds, not a total memory or availability guarantee**. nginx connection slots, TLS handshakes, buffering, kernel queues and the origin dispatcher are different resources. Timeouts are idle, not absolute: dribbling clients may retain a slot. A disconnected queued task may occupy a queue slot until a worker drains it. Rejected excess tasks close the connection, which nginx may surface as a gateway error. Python cannot cancel a stalled callback or protected operation; all four workers can be exhausted indefinitely. Limits are not shared across processes or machines. Admission may reject legitimate clients and does not establish fairness, request-smuggling resistance, sustained-attack capacity, or safe external side effects. Operators must supply separate host resource budgets and response, dependency and process lifecycle controls.

## Tests and evidence

`tests/test_bounded_ingress.py` checks response and header bounds, both WSGI output paths, closure/release on errors and mandatory explicit UID/group configuration. `tests/test_ingress_peer_uid.py` exercises this entrypoint with real nginx TLS, distinct unprivileged UIDs, blocked origin/other-UID access, single/chained/duplicate forwarded-header spoofing, a deliberate successful proxy-UID forgery, slow-body saturation/recovery and an oversized response. `tests/test_ingress_dispatcher.py` separately tests the pinned dispatcher's fixed queue and recovery. The Linux CI installs nginx and executes the real-UID cases. Test data and principals are synthetic; passing tests are not host authentication, an independent audit, or a production readiness certification.

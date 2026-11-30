"""PostgreSQL atomic-state experiment, NOT a supported enforcement backend.

One locked row per synthetic domain serializes admission and replay operations.
This intentionally does not implement Archx's policy/matching engine, external
business-operation idempotency, authenticated transport, failover fencing,
backup recovery, or a trustworthy clock. Do not use it as a security boundary.
"""
import hashlib
import json
import math
import re

_HEX = re.compile(r'[0-9a-f]{64}\Z')
MAX_WINDOWS = 128
MAX_NONCES = 128
MAX_RECEIPTS = 256
MAX_BUCKETS = 8
MAX_PAYLOAD_BYTES = 262144


def _digest(value):
    if type(value) is not str or not _HEX.fullmatch(value):
        raise ValueError('expected a fixed-size synthetic digest')
    return value


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('invalid bounded value')
    return value


def initialize(connect):
    """Provision the isolated experiment table; caller supplies a test database."""
    with connect() as con:
        con.execute('CREATE TABLE IF NOT EXISTS archx_research_state '
                    '(domain text PRIMARY KEY, payload jsonb NOT NULL)')


def _run(connect, domain, callback):
    # All remote failures, including ambiguous commit, remain unavailable.
    # Never echo driver exceptions; DSNs and server errors can contain secrets.
    try:
        with connect() as con:
            con.execute("SET LOCAL lock_timeout = '2s'")
            con.execute("SET LOCAL statement_timeout = '3s'")
            con.execute("INSERT INTO archx_research_state(domain, payload) "
                        "VALUES (%s, %s::jsonb) ON CONFLICT (domain) DO NOTHING",
                        (domain, '{"version":2,"last_time":null,"windows":{},"nonces":{},"receipts":{}}'))
            row = con.execute('SELECT octet_length(payload::text) FROM archx_research_state '
                              'WHERE domain=%s FOR UPDATE', (domain,)).fetchone()
            if row is None or type(row[0]) is not int or not 1 <= row[0] <= MAX_PAYLOAD_BYTES:
                raise ValueError('missing or oversized state')
            # The row is locked before checking the size and reading the JSON;
            # no concurrent cooperating writer can change it between queries.
            state = con.execute('SELECT payload FROM archx_research_state WHERE domain=%s',
                                (domain,)).fetchone()[0]
            # Sample time only after acquiring the row lock; waiting can expire
            # a challenge or fixed window. The database clock remains untrusted.
            now = float(con.execute('SELECT extract(epoch from clock_timestamp())').fetchone()[0])
            if (type(state) is not dict or set(state) != {'version', 'last_time', 'windows', 'nonces', 'receipts'} or
                    type(state['version']) is not int or state['version'] != 2 or
                    any(type(state[name]) is not dict for name in ('windows', 'nonces', 'receipts'))):
                raise ValueError('invalid state')
            # Entry counts are validated independently of the byte limit. The
            # server still converts JSON to text for the size check, and the
            # database remains trusted, not a production security boundary.
            if (len(state['windows']) > MAX_WINDOWS or len(state['nonces']) > MAX_NONCES or
                    len(state['receipts']) > MAX_RECEIPTS):
                raise ValueError('oversized state')
            if not math.isfinite(now) or now <= 0: raise ValueError('invalid clock')
            last = state['last_time']
            if last is not None:
                if type(last) not in (int, float) or not math.isfinite(last) or last <= 0 or now < last:
                    raise ValueError('clock moved backwards or state is invalid')
            state['last_time'] = now
            for name in ('windows', 'nonces', 'receipts'):
                for key, value in state[name].items():
                    _digest(key)
                    if (type(value) is not dict or type(value.get('expires')) not in (int, float) or
                            not math.isfinite(value['expires'])):
                        raise ValueError('invalid expiry')
                    if name == 'windows':
                        if set(value) != {'expires', 'count', 'limit', 'duration'}: raise ValueError('invalid window')
                        _integer(value['limit'], 1, 100000)
                        _integer(value['count'], 0, value['limit'])
                        _integer(value['duration'], 1, 3600)
                    elif name == 'nonces':
                        if set(value) != {'expires', 'peer'}: raise ValueError('invalid nonce')
                        _digest(value['peer'])
                    else:
                        if (set(value) != {'expires', 'fingerprint', 'result'} or
                                value['result'] not in ('allowed', 'rate_limited', 'invalid_nonce')):
                            raise ValueError('invalid receipt')
                        _digest(value['fingerprint'])
                state[name] = {key: value for key, value in state[name].items() if value['expires'] > now}
            result = callback(state, now)
            encoded = json.dumps(state, sort_keys=True, separators=(',', ':'))
            if len(encoded.encode('utf-8')) > MAX_PAYLOAD_BYTES: raise ValueError('oversized updated state')
            written = con.execute('UPDATE archx_research_state SET payload=%s::jsonb WHERE domain=%s '
                                  'RETURNING octet_length(payload::text)', (encoded, domain)).fetchone()
            if written is None or written[0] > MAX_PAYLOAD_BYTES:
                raise ValueError('updated state exceeds database byte limit')
        return result
    except Exception:
        return 'unavailable'


def issue(connect, domain, peer, nonce, ttl):
    """Insert an externally generated nonce digest; no token generation here."""
    try:
        for value in (domain, peer, nonce): _digest(value)
        _integer(ttl, 1, 300)
    except ValueError:
        return 'invalid'
    def apply(state, now):
        if nonce in state['nonces'] or len(state['nonces']) >= MAX_NONCES: return 'unavailable'
        state['nonces'][nonce] = {'peer': peer, 'expires': now + ttl}
        return 'issued'
    return _run(connect, domain, apply)


def admit(connect, domain, operation, peer, nonce, buckets, window_seconds, receipt_seconds):
    """Atomically charge all buckets and consume one nonce or deny without charge.

    A receipt makes repeated calls with the same ID and request return the same
    result during its retention window. It does NOT prevent the host from running
    its protected business operation twice; that requires independent coupling.
    """
    try:
        for value in (domain, operation, peer, nonce): _digest(value)
        _integer(window_seconds, 1, 3600)
        _integer(receipt_seconds, 1, 3600)
        if type(buckets) is not dict or not 1 <= len(buckets) <= MAX_BUCKETS:
            raise ValueError('invalid buckets')
        buckets = dict(buckets)
        for key, limit in buckets.items():
            _digest(key)
            _integer(limit, 1, 100000)
    except (ValueError, RuntimeError):
        return 'invalid'
    canonical = json.dumps({'peer': peer, 'nonce': nonce, 'buckets': buckets,
                            'window_seconds': window_seconds, 'receipt_seconds': receipt_seconds},
                           sort_keys=True, separators=(',', ':'))
    fingerprint = hashlib.sha256(canonical.encode('ascii')).hexdigest()
    def apply(state, now):
        existing = state['receipts'].get(operation)
        if existing is not None:
            return existing['result'] if existing['fingerprint'] == fingerprint else 'conflict'
        if len(state['receipts']) >= MAX_RECEIPTS: return 'unavailable'
        stored_nonce = state['nonces'].get(nonce)
        if stored_nonce is None or stored_nonce['peer'] != peer:
            result = 'invalid_nonce'
        elif len(state['windows']) + sum(key not in state['windows'] for key in buckets) > MAX_WINDOWS:
            result = 'unavailable'
        elif any(key in state['windows'] and
                 (state['windows'][key]['limit'] != limit or
                  state['windows'][key]['duration'] != window_seconds) for key, limit in buckets.items()):
            # Configuration changes require an explicit design, not implicit reset.
            result = 'unavailable'
        elif any(state['windows'].get(key, {}).get('count', 0) >= limit for key, limit in buckets.items()):
            result = 'rate_limited'
        else:
            for key, limit in buckets.items():
                if key not in state['windows']:
                    state['windows'][key] = {'count': 0, 'limit': limit, 'duration': window_seconds,
                                             'expires': now + window_seconds}
                state['windows'][key]['count'] += 1
            del state['nonces'][nonce]
            result = 'allowed'
        # Capacity/configuration errors are not receipts: a caller may retry the
        # same request after recovery, without partially consuming anything.
        if result != 'unavailable':
            state['receipts'][operation] = {'fingerprint': fingerprint, 'result': result,
                                             'expires': now + receipt_seconds}
        return result
    return _run(connect, domain, apply)

"""Offline, explicitly invoked tightening of schema-3 prototype quotas.

Not a general schema migration, backup/restore facility or deployment tool.
The operator must stop ALL old clients (including older code that does not
recheck metadata). Database and directory are trusted and privately owned.
"""
import copy

from engine import policy
from sqlite_engine import SQLiteEngine, persistent_checks

_MUTABLE = frozenset(('max_requests', 'ip_max_requests', 'device_max_requests',
                      'ip_challenge_after', 'messages'))


def _validated(value):
    if not isinstance(value, dict) or not isinstance(value.get('name'), str):
        raise ValueError('A complete policy is required')
    value = copy.deepcopy(value)
    try:
        normalized = policy(value['name'], {k: v for k, v in value.items() if k != 'name'})
    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError('Invalid policy') from exc
    if normalized != value:
        raise ValueError('Policy must be complete and canonical')
    return value


def tighten_policy(engine, target):
    """Tighten quotas without weakening them or deleting persistent state."""
    return switch_policy(engine, target)


def switch_policy(engine, target, *, allow_weakening=False):
    """Explicitly switch quota thresholds without resetting stored state.

    Quota loosening, including rollback after a tightening, is refused unless
    `allow_weakening=True`. It then intentionally allows requests under the
    looser threshold; this is an operator-authorized policy change, not recovery
    of a prior security posture. The operator must stop and drain ALL old and
    new writers, including old binaries without transaction-time checks. Window
    durations, retention, matching and other semantic fields cannot be changed.
    A return means the update committed, not that every host has switched or
    that an error after a commit attempt implies rollback.
    """
    if type(allow_weakening) is not bool:
        raise ValueError('Explicit boolean authorization required')
    if not isinstance(engine, SQLiteEngine):
        raise ValueError('SQLiteEngine required')
    old, new = _validated(engine.settings), _validated(target)
    if any(old.get(k) != new.get(k) for k in (set(old) | set(new)) - _MUTABLE):
        raise ValueError('Only quota tightening is supported')
    if not allow_weakening:
        if new['max_requests'] > old['max_requests']:
            raise ValueError('Default quota cannot increase')
        for name in ('ip_max_requests', 'device_max_requests'):
            if new.get(name, new['max_requests']) > old.get(name, old['max_requests']):
                raise ValueError('Effective quota cannot increase')
        if 'ip_challenge_after' in old and ('ip_challenge_after' not in new or
                                           new['ip_challenge_after'] > old['ip_challenge_after']):
            raise ValueError('Existing IP challenge cannot be removed or weakened')
    expected = persistent_checks(engine.secret, new)
    con = engine.connect()
    try:
        engine._begin_writer(con)
        changed = con.execute("UPDATE meta SET value=? WHERE name='policy_check'",
                              (expected['policy_check'],)).rowcount
        if changed != 1:
            raise ValueError('Policy metadata missing')
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()

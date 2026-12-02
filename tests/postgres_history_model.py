"""Small bounded sequential specification for the PostgreSQL research fixture.

No expiry or capacity occurs in the checked histories. This is deliberately
independent from the experiment implementation and is not a general-purpose
linearizability checker or evidence about a distributed system.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Event:
    kind: str
    operation: str
    nonce: str
    start: int
    end: int
    result: str


def step(state, event):
    """Return (new state, result) for one event, without mutating the input."""
    present, count, receipts = state
    present, receipts = set(present), dict(receipts)
    if event.kind == 'issue':
        if event.nonce in present:
            result = 'unavailable'
        else:
            present.add(event.nonce)
            result = 'issued'
    elif event.kind == 'admit':
        old = receipts.get(event.operation)
        if old is not None:
            result = old[1] if old[0] == event.nonce else 'conflict'
        else:
            if event.nonce not in present:
                result = 'invalid_nonce'
            elif count >= 2:
                result = 'rate_limited'
            else:
                present.remove(event.nonce)
                count += 1
                result = 'allowed'
            receipts[event.operation] = (event.nonce, result)
    else:
        raise ValueError('unknown model operation')
    return (frozenset(present), count, receipts), result


def has_linearization(events, initial, final):
    """Exhaustively check results, final state and real-time order (max 8 calls)."""
    if len(events) > 8 or any(event.start > event.end for event in events):
        raise ValueError('invalid bounded history')
    predecessors = [sum(1 << j for j, other in enumerate(events)
                        if i != j and other.end < event.start)
                    for i, event in enumerate(events)]
    complete = (1 << len(events)) - 1

    def search(mask, state):
        if mask == complete:
            present, count, receipts = state
            return (present, count, {key: value[1] for key, value in receipts.items()}) == final
        for i, event in enumerate(events):
            bit = 1 << i
            if mask & bit or predecessors[i] & ~mask:
                continue
            next_state, result = step(state, event)
            if result == event.result and search(mask | bit, next_state):
                return True
        return False
    return search(0, initial)

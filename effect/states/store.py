"""Bind states once, update shared observers once at each packet observation."""
from dataclasses import dataclass
from collections import defaultdict, deque
import ipaddress
from ...rules.matching import matches


def group_key(row, params):
    fields = params.get('group_by', ['srcIP'])
    if isinstance(fields, str): fields = [fields]
    values = []
    for name in fields:
        value = row.get(name)
        if name == 'connection' and value is None:
            endpoints = sorted(((row.get('srcIP'), row.get('srcPort')),
                                (row.get('dstIP'), row.get('dstPort'))), key=repr)
            value = (row.get('proto'), *endpoints)
        if name in {'srcIP', 'dstIP'} and params.get('prefix') is not None and value is not None:
            value = str(ipaddress.ip_network(f"{value}/{params['prefix']}", strict=False))
        values.append(value)
    return tuple(values)


@dataclass
class Binding:
    kind: str
    scope: str
    at: str
    config: dict
    state: object
    selector: dict | list | None = None
    observing: bool = False
    view: object = None


class StateStore:
    def __init__(self, saved=None):
        self.bindings = {}
        self.observed = set()
        self.observed_states = set()
        self.saved = {(entry['kind'], entry['scope'], entry['observe_at']): entry
                      for entry in saved or ()}

    def bind(self, kind, scope, at, config, factory, *, selector=None, observing=False, view=None):
        key = kind, scope, at
        if key in self.bindings:
            binding = self.bindings[key]
            if binding.config != config or binding.selector != selector:
                raise ValueError(f'共享状态的参数或观察范围冲突: {kind}/{scope}/{at}')
            return binding.state
        state = factory()
        if key in self.saved:
            restored = _restore(self.saved[key]['data'])
            # The candidate configuration remains authoritative when the same
            # maintained observations are used to evaluate another proposal.
            configured = {
                'bucket': ('rate', 'capacity'), 'counter': ('seconds',),
                'trigger': ('pps', 'kbps', 'window', 'confirmations', 'recovery', 'mode'),
                'flows': ('target', 'idle_timeout'), 'connections': ('target', 'idle_timeout'),
                'application': ('services',), 'fragments': ('timeout',),
                'auth': ('timeout', 'validity', 'key_config')}.get(kind, ())
            if kind == 'statistics': configured = ('seconds', 'cycles')
            if self.saved[key].get('config') != config:
                restored.update({name: getattr(state, name) for name in configured})
                if kind == 'list':
                    # Current static entries replace old static configuration;
                    # learned bans remain maintained observations with an owner.
                    restored['entries'] = state.entries + [entry for entry in restored['entries']
                                                            if entry.get('owner') is not None]
            state.__dict__.update(restored)
        self.bindings[key] = Binding(kind, scope, at, dict(config), state, selector, observing, view)
        return state

    def begin(self, packet):
        self.observed.clear()
        self.observed_states.clear()
        for binding in self.bindings.values():
            advance = getattr(binding.state, 'advance', None)
            stamp = (packet.get('ts_unix', packet['ts']) if binding.config.get('absolute_time') or
                     binding.kind == 'connections'
                     else packet['ts'])
            if advance: advance(stamp)

    def observe_at(self, at, packet):
        for key, binding in self.bindings.items():
            if binding.at != at or not binding.observing or key in self.observed:
                continue
            self.observed.add(key)
            row = packet
            if binding.view is not None and id(binding.view) in self.observed_states:
                latest = binding.view.latest
                row = (latest[0] if isinstance(latest, tuple) else latest) or packet
            if binding.selector is not None and not matches(row, binding.selector):
                continue
            if binding.kind == 'trigger':
                stamp = row.get('ts_unix', row['ts']) if binding.config.get('absolute_time') else row['ts']
                count = row.get(binding.config['count_field'], 0) if 'count_field' in binding.config else 1
                for index in range(count): binding.state.add(stamp, row.get('size', 0) if index == 0 else 0)
            elif binding.kind == 'connections':
                binding.state.feed(row)
            else:
                binding.state.observe(row)
            self.observed_states.add(id(binding.state))

    def describe(self):
        return [{'kind': value.kind, 'scope': value.scope, 'observe_at': value.at,
                 'config': value.config} for value in self.bindings.values()]

    def snapshot(self):
        # Application observers retain the freshly bound FlowState reference.
        # Everything else is data, including nested stream/counter state.
        return [{'kind': binding.kind, 'scope': binding.scope, 'observe_at': binding.at,
                 'config': binding.config,
                 'data': _save({key: value for key, value in vars(binding.state).items()
                                if key != 'flows'})}
                for binding in self.bindings.values()]


def _save(value):
    """JSON-compatible state data, preserving tuple keys and collection types."""
    if value is None or isinstance(value, (bool, int, float, str)): return value
    if isinstance(value, (bytes, bytearray)):
        return {'type': type(value).__name__, 'value': value.hex()}
    if isinstance(value, dict):
        result = {'type': 'dict', 'value': [[_save(k), _save(v)] for k, v in value.items()]}
        if isinstance(value, defaultdict): result['factory'] = value.default_factory.__name__
        return result
    if isinstance(value, (list, tuple, set, frozenset, deque)):
        items = sorted(value, key=repr) if isinstance(value, (set, frozenset)) else value
        return {'type': type(value).__name__, 'value': [_save(v) for v in items]}
    return {'type': type(value).__name__, 'value': _save(vars(value))}


def _restore(value):
    if not isinstance(value, dict): return value
    kind, data = value['type'], value['value']
    if kind in {'bytes', 'bytearray'}:
        result = bytes.fromhex(data)
        return bytearray(result) if kind == 'bytearray' else result
    if kind == 'dict':
        factories = {'dict': dict, 'set': set, 'int': int, 'list': list, 'deque': deque}
        result = defaultdict(factories[value['factory']]) if 'factory' in value else {}
        result.update((_restore(k), _restore(v)) for k, v in data)
        return result
    collections = {'list': list, 'tuple': tuple, 'set': set, 'frozenset': frozenset, 'deque': deque}
    if kind in collections: return collections[kind](_restore(v) for v in data)
    from .streams import StreamState, TLSState, HTTPStreamState
    from .counters import WindowCounterState
    classes = {'StreamState': StreamState, 'TLSState': TLSState, 'HTTPStreamState': HTTPStreamState,
               'WindowCounterState': WindowCounterState}
    result = classes[kind]()
    result.__dict__.update(_restore(data))
    return result

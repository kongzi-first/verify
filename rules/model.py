"""The single configuration representation used by analysis and simulation."""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    target: str
    action: str
    variant: str = ''
    command: str = ''
    match: dict | list = field(default_factory=dict)
    limit: float | None = None
    unit: str | None = None
    scope_note: str = ''
    parameters: dict = field(default_factory=dict)
    id: str = ''
    priority: int | None = None
    module: str = ''
    observe_at: str = ''
    state_scope: str = ''
    collateral_checked: bool = True


@dataclass(frozen=True)
class Policy:
    target: str
    actions: tuple[Rule, ...]
    order_source: str = 'default_model_order'
    stages: tuple[str, ...] = ()
    priority_direction: str = 'ascending'
    events: tuple[dict, ...] = ()
    device_order_verified: bool = False

    @property
    def action_ids(self):
        return tuple(rule.id for rule in self.actions)


def parse_model_plan(plan):
    """Read an explicit simulation configuration; this is not Huawei CLI syntax."""
    import ipaddress
    target = str(ipaddress.ip_address(plan['target']))
    actions = []
    for item in plan['rules']:
        actions.append(Rule(
            target, item['action'], item.get('variant', ''), match=item.get('match', {}),
            parameters=dict(item.get('parameters', {})), id=item['id'],
            priority=item.get('priority'), module=item.get('module', ''),
            observe_at=item.get('observe_at', ''), state_scope=item.get('state_scope', '')))
    if not actions or len({r.id for r in actions}) != len(actions):
        raise ValueError('规则需要非空且唯一的id')
    execution = plan.get('execution', {})
    if execution.get('priority_direction', 'ascending') not in {'ascending', 'descending'}:
        raise ValueError('priority_direction必须为ascending或descending')
    return Policy(target, tuple(actions), 'configured_priority_and_default_order',
                  tuple(execution.get('stages', ())), execution.get('priority_direction', 'ascending'),
                  tuple(plan.get('events', ())))

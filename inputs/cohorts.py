"""Validate attack cohorts independently of action selection and packet decisions."""
import math


def fraction(value):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 1


def attacks(context):
    if 'attacks' in context:
        if context.get('attack'):
            raise ValueError('attack 与 attacks 不能同时提供')
        rows = context['attacks']
    else:
        attack = context.get('attack') or {}
        if not isinstance(attack, dict):
            raise ValueError('attack 必须是字典')
        if attack.get('components'):
            if not isinstance(attack['components'], list):
                raise ValueError('attack.components 必须是列表')
            rows = [{**row, 'min_reduction': row.get('min_reduction', attack.get('min_reduction'))}
                    for row in attack['components'] if isinstance(row, dict)]
            if len(rows) != len(attack['components']):
                raise ValueError('攻击组件必须是字典')
        else:
            rows = [attack]
    if not isinstance(rows, list) or not rows or any(not isinstance(row, dict) for row in rows):
        raise ValueError('需要非空攻击描述列表')
    result = []
    for index, row in enumerate(rows):
        name = row.get('name') or f'attack_{index + 1}'
        selector = row.get('match')
        valid_match = (selector is None or isinstance(selector, dict) or
                       isinstance(selector, list) and bool(selector) and
                       all(isinstance(clause, dict) and clause for clause in selector))
        if not isinstance(name, str) or not valid_match:
            raise ValueError('攻击名称或match格式无效')
        result.append({**row, 'name': name})
    if len({row['name'] for row in result}) != len(result):
        raise ValueError('攻击名称重复')
    return result


def business(context):
    rows = context.get('business') or []
    if not isinstance(rows, list) or any(not isinstance(row, dict) or
            not isinstance(row.get('name'), str) or not row['name'] or
            (row.get('match') is not None and not isinstance(row['match'], dict)) for row in rows):
        raise ValueError('业务必须是含唯一名称和match的列表')
    if len({row['name'] for row in rows}) != len(rows):
        raise ValueError('业务名称重复')
    return rows

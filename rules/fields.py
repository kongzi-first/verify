"""Shared deterministic field normalization for symbolic and packet checks."""

TCP_BITS = {'tcp_fin': 1, 'tcp_syn': 2, 'tcp_rst': 4, 'tcp_psh': 8,
            'tcp_ack': 16, 'tcp_urg': 32, 'tcp_ece': 64, 'tcp_cwr': 128,
            'tcp_ns': 256}


def normalize_match(selector):
    """Express exact TCP flags with the same bits used by existing SYN/ACK rules.

    Independent flags and SYN/ACK variables would permit impossible witnesses.
    Conjunction preserves explicit, possibly contradictory field constraints.
    """
    result = dict(selector)
    if 'tcp_flags' not in result:
        return result
    flags = result.pop('tcp_flags')
    if isinstance(flags, dict) and set(flags) == {'in'}:
        return {'all': [result, {'any': [normalize_match({'tcp_flags': value}) for value in flags['in']]}]}
    if type(flags) is not int or not 0 <= flags <= 511:
        raise ValueError('tcp_flags 必须是 0–511 的精确整数')
    for field, value in [('proto', 6), *[(name, int(bool(flags & bit)))
                                      for name, bit in TCP_BITS.items()]]:
        result[field] = ({'all': [result[field], value]} if field in result else value)
    return result

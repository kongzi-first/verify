"""Read only the capture bound to one upstream detector window."""

from __future__ import annotations

import io
import ipaddress
from pathlib import Path

import dpkt


def dns_fields(payload):
    """Parse one DNS message; reused for raw, reassembled and TCP payloads."""
    try:
        dns = dpkt.dns.DNS(payload)
        fields = {'dns_malformed': False, 'dns_query': not dns.qr and bool(dns.qd)}
        if dns.qd: fields['dns_qname'] = dns.qd[0].name.rstrip('.').lower()
        return fields
    except (dpkt.UnpackError, ValueError):
        return {'dns_malformed': True, 'dns_query': False}


def packets(data: bytes) -> list[dict]:
    rows = []
    with io.BytesIO(data) as source:
        reader = dpkt.pcap.Reader(source)
        linktype = reader.datalink()
        records = iter(reader)
        while True:
            offset = source.tell()
            try:
                stamp, frame_bytes = next(records)
            except StopIteration:
                break
            if linktype == dpkt.pcap.DLT_EN10MB:
                ip = dpkt.ethernet.Ethernet(frame_bytes).data
            elif linktype in {dpkt.pcap.DLT_RAW, 101}:
                ip = dpkt.ip.IP(frame_bytes)
            else:
                raise ValueError(f"不支持的 PCAP 链路类型: {linktype}")
            row = {"record_offset": offset, "ts": float(stamp), "size": len(frame_bytes),
                   "srcIP": None, "dstIP": None, "proto": None, "frag": 0,
                   "ip_len": None, "payload_class": "none"}
            if isinstance(ip, dpkt.ip.IP):
                if ip.mf or ip.offset:
                    position = 1 if ip.offset == 0 else (2 if ip.mf else 3)
                else:
                    position = 0
                row.update(size=len(ip), ip_len=len(ip),
                           srcIP=str(ipaddress.IPv4Address(ip.src)),
                           dstIP=str(ipaddress.IPv4Address(ip.dst)), proto=ip.p,
                           frag=int(bool(ip.mf or ip.offset)), frag_id=ip.id,
                           frag_offset=ip.offset,
                           fragment_position=position,
                           frag_payload_len=len(ip) - ip.hl * 4)
                row['ip_malformed'] = ip.hl < 5 or bool(ip.len and ip.len < ip.hl * 4)
                if row['frag']:
                    row['fragment_payload'] = bytes(ip.data)
                if isinstance(ip.data, (dpkt.udp.UDP, dpkt.tcp.TCP)):
                    row["srcPort"], row["dstPort"] = ip.data.sport, ip.data.dport
                    row["payload"] = bytes(ip.data.data)
                    row["payload_class"] = "a64" if row["payload"] == b"A" * 64 else "none"
                if isinstance(ip.data, dpkt.udp.UDP) and not row['frag']:
                    row['udp_malformed'] = ip.data.ulen < 8 or bool(ip.len and ip.data.ulen != ip.len - ip.hl * 4)
                if isinstance(ip.data, dpkt.tcp.TCP):
                    row.update(tcp_flags=ip.data.flags, tcp_seq=ip.data.seq,
                               tcp_ack_number=ip.data.ack, tcp_window=ip.data.win,
                               tcp_options=bytes(ip.data.opts),
                               tcp_syn=int(bool(ip.data.flags & dpkt.tcp.TH_SYN)),
                               tcp_ack=int(bool(ip.data.flags & dpkt.tcp.TH_ACK)),
                               tcp_fin=int(bool(ip.data.flags & dpkt.tcp.TH_FIN)),
                               tcp_rst=int(bool(ip.data.flags & dpkt.tcp.TH_RST)))
                if isinstance(ip.data, dpkt.udp.UDP) and ip.data.dport == 53 and not row['frag']:
                    row.update(dns_fields(ip.data.data))
            rows.append(row)
    return rows


def load_traffic(context: dict, *, capture=None, markers=None) -> tuple[list[dict], list[str], dict]:
    """Load W for statistical verification and restore upstream suspect labels."""
    if capture is None:
        from .window import prepare_context
        context, capture, markers = prepare_context(context)
    window = context['window']
    path = capture['path']
    data = Path(path).read_bytes()
    rows = packets(data)
    if not rows: raise ValueError('窗口 PCAP 没有报文')
    if any(row.get('srcIP') is not None and
           window['victim_ip'] not in (row.get('srcIP'), row.get('dstIP')) for row in rows):
        raise ValueError('窗口含有与上游目标无关的流量')
    actual_offsets = {row['record_offset'] for row in rows}
    if any(offsets - actual_offsets for offsets in markers.values()):
        raise ValueError('可疑包标记指向窗口中不存在的记录')
    for row in rows:
        row['suspect_attacks'] = frozenset(index for index, offsets in markers.items()
                                          if row['record_offset'] in offsets)
        row['suspect'] = bool(row['suspect_attacks'])
    rows.sort(key=lambda row: row["ts"])
    first = rows[0]["ts"]
    for row in rows:
        row['ts_unix'] = row['ts']
        row["ts"] -= first

    return rows, [], {'window_id': window.get('window_id'), 'path': str(Path(path).resolve()),
                       'size_bytes': len(data), 'packet_count': len(rows),
                       'scope': 'upstream_window_only'}

"""Read only the capture bound to one upstream detector window."""

from __future__ import annotations

import hashlib
import io
import ipaddress
from pathlib import Path
import re

import dpkt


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
            row = {"record_offset": offset, "ts": float(stamp), "frame": frame_bytes, "size": len(frame_bytes),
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
                if isinstance(ip.data, (dpkt.udp.UDP, dpkt.tcp.TCP)):
                    row["srcPort"], row["dstPort"] = ip.data.sport, ip.data.dport
                    row["payload"] = bytes(ip.data.data)
                    row["payload_class"] = "a64" if row["payload"] == b"A" * 64 else "none"
                if isinstance(ip.data, dpkt.tcp.TCP):
                    row.update(tcp_flags=ip.data.flags, tcp_seq=ip.data.seq,
                               tcp_ack_number=ip.data.ack, tcp_window=ip.data.win,
                               tcp_options=bytes(ip.data.opts),
                               tcp_syn=int(bool(ip.data.flags & dpkt.tcp.TH_SYN)),
                               tcp_ack=int(bool(ip.data.flags & dpkt.tcp.TH_ACK)),
                               tcp_fin=int(bool(ip.data.flags & dpkt.tcp.TH_FIN)),
                               tcp_rst=int(bool(ip.data.flags & dpkt.tcp.TH_RST)))
                if isinstance(ip.data, dpkt.udp.UDP) and ip.data.dport == 53:
                    try:
                        dns = dpkt.dns.DNS(ip.data.data)
                        row["dns_query"] = dns.qr == dpkt.dns.DNS_Q and bool(dns.qd)
                        if row["dns_query"]:
                            row["dns_qname"] = dns.qd[0].name.rstrip('.').lower()
                    except (dpkt.UnpackError, ValueError):
                        row["dns_query"] = False
            rows.append(row)
    return rows


def validate_window(context: dict) -> dict:
    """Check the upstream record without opening its PCAP."""
    if not isinstance(context, dict):
        raise ValueError('context 必须是字典')
    allowed = {'window', 'attack', 'attacks', 'business', 'scope_note', 'include_packet_trace'}
    if context.keys() - allowed:
        raise ValueError('不支持独立流量输入或额外 context 字段: ' + ', '.join(sorted(context.keys() - allowed)))
    cohorts = [context.get('attack') or {}, *context.get('attacks', []),
               *context.get('business', [])]
    def reject_paths(value):
        if isinstance(value, dict):
            if {'pcap', 'raw_pcap', 'source_window', 'window'} & value.keys():
                raise ValueError('攻击和业务描述不能指定流量文件')
            for item in value.values():
                reject_paths(item)
        elif isinstance(value, list):
            for item in value:
                reject_paths(item)
    reject_paths(cohorts)
    window = context.get('window')
    if not isinstance(window, dict) or window.get('schema_version') != 'online-window-v4':
        raise ValueError('必须提供上游 online-window-v4 窗口')
    identity = window.get('window_id')
    if not isinstance(identity, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', identity):
        raise ValueError('上游窗口 window_id 无效')
    ipaddress.ip_address(window.get('victim_ip'))
    evidence = ((window.get('attack_detection') or {}).get('evidence') or {})
    if evidence.get('window_id') != identity or evidence.get('victim_ip') != window.get('victim_ip'):
        raise ValueError('上游窗口与采集证据身份不一致')
    capture = evidence.get('source_capture') or {}
    path, checksum, size = capture.get('path'), capture.get('sha256'), capture.get('size_bytes')
    if (not isinstance(path, str) or not Path(path).is_absolute() or
            capture.get('name') != identity + '.pcap' or Path(path).name != capture['name'] or
            not isinstance(checksum, str) or not re.fullmatch(r'[0-9a-f]{64}', checksum) or
            type(size) is not int or size <= 24 or
            evidence.get('source_pcap_sha256') != checksum or
            evidence.get('source_pcap_size_bytes') != size):
        raise ValueError('上游 source_capture 路径、大小或 SHA256 记录无效')
    metadata = window.get('capture') or {}
    count = metadata.get('packet_count')
    seconds = metadata.get('capture_seconds_limit')
    if (type(count) is not int or not 1 <= count <= 100000 or
            type(seconds) is not int or not 1 <= seconds <= 10):
        raise ValueError('缺少有效的有限窗口采集元数据')
    return capture


def load_traffic(context: dict) -> tuple[list[dict], list[str], dict]:
    """Load W for statistical verification and restore upstream suspect labels."""
    capture = validate_window(context)
    window = context['window']
    evidence = window['attack_detection']['evidence']
    markers = evidence.get('suspicious_packet_offsets')
    if not isinstance(markers, dict):
        raise ValueError('上游窗口缺少可疑包标记，不能用范围条件代替标记')
    from .cohorts import attacks
    indices = {str(row.get('observation_index', index)) for index, row in enumerate(attacks(context))}
    if not indices <= markers.keys():
        raise ValueError('上游可疑标记缺少对应攻击标签')
    selected = {}
    for key, offsets in markers.items():
        if (not isinstance(key, str) or not key.isdigit() or not isinstance(offsets, list) or
                any(type(offset) is not int or offset < 24 for offset in offsets) or
                len(set(offsets)) != len(offsets)):
            raise ValueError('可疑包记录偏移格式无效')
        selected[int(key)] = set(offsets)
    path, checksum, size = capture['path'], capture['sha256'], capture['size_bytes']
    count = window['capture']['packet_count']
    identity = window['window_id']
    # Parse the exact bytes whose digest was checked, even if the file changes later.
    data = Path(path).read_bytes()
    if len(data) != size or hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError('窗口 PCAP 与上游记录的大小或 SHA256 不一致')
    rows = packets(data)
    if len(rows) != count:
        raise ValueError('窗口 PCAP 包数与上游采集记录不一致')
    if any(row.get('srcIP') is not None and
           window['victim_ip'] not in (row.get('srcIP'), row.get('dstIP')) for row in rows):
        raise ValueError('窗口含有与上游目标无关的流量')
    actual_offsets = {row['record_offset'] for row in rows}
    if any(offsets - actual_offsets for offsets in selected.values()):
        raise ValueError('可疑包标记指向窗口中不存在的记录')
    for row in rows:
        row['suspect_attacks'] = frozenset(index for index, offsets in selected.items()
                                          if row['record_offset'] in offsets)
        row['suspect'] = bool(row['suspect_attacks'])
    rows.sort(key=lambda row: row["ts"])
    first = rows[0]["ts"]
    for row in rows:
        row['ts_unix'] = row['ts']
        row["ts"] -= first

    for row in rows:
        row.pop('frame')
    return rows, [], {'window_id': identity, 'path': str(Path(path).resolve()),
                       'sha256': checksum, 'size_bytes': size, 'packet_count': count,
                       'scope': 'upstream_window_only'}

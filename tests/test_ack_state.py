"""Causal session, checkpoint and ACK replay invariants."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from verify.effect.states import TriggerState
from verify.rules.native import parse_plan
from verify.effect.runtime import replay
from verify.effect.models import bind_actions
from verify.effect.states.tcp import ConnectionState

TARGET='192.168.120.20';SOURCE='192.168.110.10';ZONE='pbx_oack123456abcdef'


def compile_plan(token, mode):
    """The registered native dialect, independent of the external compiler."""
    return {'schema': 1, 'profile': 'kt2-ACK-observation-transition-1', 'target': TARGET,
            'zone': 'pbx_oack' + token, 'ddos_mode': mode,
            'semantic_kind': 'same_owned_observation_zone_before_flow_birth_then_mode_only_transition',
            'dynamic_blacklist': False, 'saved_to_startup': False,
            'zone_commands': [f'ip address {TARGET} 32', 'ddos-mode ' + mode,
                              'anti-ddos ack-flood defend alert-rate 500',
                              'anti-ddos ack-flood defend alert-speed 200000',
                              'anti-ddos ack-flood session-check enable',
                              'anti-ddos ack-flood session-check mode auto'],
            'normalized_actions': [{'action': 'native_ACK_session_check', 'variant': 'auto',
                                    'parameters': {'enabled': True, 'mode': 'auto',
                                                   'alert_pps': 500, 'alert_kbps': 200000}}],
            'interface_prerequisites': ['anti-ddos flow-statistic enable', 'anti-ddos clean enable']}


def checkpoint(at=101, established=True, active=True):
    sessions = ConnectionState(TARGET)
    if established: handshake(sessions)
    trigger = TriggerState(pps=500, kbps=200000, mode='fixed', confirmations=2, recovery=600)
    trigger.advance(at)
    trigger.active = active
    trigger.first_trigger = 100.02 if active else None
    return {'schema': 'same-observer-ACK-state-1', 'target': TARGET, 'observer_id': ZONE,
            'alert_pps': 500, 'alert_kbps': 200000, **trigger.snapshot(),
            'sessions': sessions.snapshot(at)}


def packet(stamp,flags=16,seq=101,ack=201,port=50000,inbound=True,payload=b''):
    return {'ts':stamp,'ts_unix':stamp,'srcIP':SOURCE if inbound else TARGET,
            'dstIP':TARGET if inbound else SOURCE,'srcPort':port if inbound else 80,
            'dstPort':80 if inbound else port,'proto':6,'frag':0,'fragment_position':0,
            'tcp_flags':flags,'tcp_seq':seq,'tcp_ack_number':ack,'tcp_syn':int(bool(flags&2)),
            'tcp_ack':int(bool(flags&16)),'tcp_rst':int(bool(flags&4)),
            'tcp_fin':int(bool(flags&1)),'payload':payload,'size':40+len(payload)}


def handshake(state,start=100.):
    state.feed(packet(start,2,100,0))
    state.feed(packet(start+.01,18,200,101,inbound=False))
    state.feed(packet(start+.02))


class ACKStateTests(unittest.TestCase):
    def test_connection_history_has_no_fixed_generation_quota(self):
        state = ConnectionState(TARGET)
        for index in range(20001):
            state.feed(packet(index, flags=2, seq=100, ack=0, port=10000 + index))
        restored = ConnectionState(TARGET, state.snapshot())
        self.assertEqual(len(restored.groups), 20001)
        for index in range(65):
            restored.feed(packet(30000 + index * 2, flags=2, seq=index * 1000, ack=0, port=50000))
            restored.feed(packet(30001 + index * 2, flags=4, seq=index * 1000 + 1, ack=0, port=50000))
        self.assertEqual(len(ConnectionState(TARGET, restored.snapshot()).groups[(SOURCE, 50000, TARGET, 80)]), 65)

    def test_configured_timeout_reclaims_closed_generations_and_preserves_recent_retry(self):
        state = ConnectionState(TARGET, idle_timeout=1)
        state.feed(packet(0, flags=2, seq=100, ack=0))
        state.feed(packet(.1, flags=4, seq=101, ack=0))
        state.advance(.5)
        self.assertTrue(state.feed(packet(.5, flags=4, seq=101, ack=0))['generation_observed'])
        state.advance(1.1)
        self.assertFalse(state.groups)

    def test_orphan_ACK_never_creates_a_session(self):
        s=ConnectionState(TARGET)
        for i in range(10):self.assertFalse(s.feed(packet(100+i))['generation_observed'])
        self.assertEqual(s.snapshot()['groups'],[])

    def test_matching_handshake_ack_number_and_tuple_generation(self):
        s=ConnectionState(TARGET);handshake(s)
        self.assertTrue(s.feed(packet(101))['established'])
        self.assertFalse(s.feed(packet(102,ack=999999))['established'])
        s.feed(packet(103,2,10000,0))
        self.assertFalse(s.feed(packet(104,seq=10001,ack=30001))['established'])

    def test_sequence_wrap_is_supported(self):
        s=ConnectionState(TARGET)
        s.feed(packet(1,2,0xffffffff,0));s.feed(packet(2,18,0xffffffff,0,inbound=False))
        self.assertTrue(s.feed(packet(3,16,0,0))['established'])

    def test_closed_connection_retransmission_survives_checkpoint(self):
        state = ConnectionState(TARGET)
        handshake(state)
        state.feed(packet(101, payload=b'\x00\xff'))
        state.feed(packet(102, flags=20, seq=103))
        saved = json.loads(json.dumps(state.snapshot()))
        restored = ConnectionState(TARGET, saved)
        self.assertTrue(restored.feed(packet(103, payload=b'\x00\xff'))['generation_observed'])
        self.assertFalse(restored.feed(packet(104, payload=b'\x00\xfe'))['generation_observed'])

    def test_rate_confirmation_and_quiet_expiry_survive_checkpoints(self):
        s=TriggerState(pps=2, mode='fixed', confirmations=2, recovery=600)
        for stamp in (10.1,10.2,11.1,11.2):s.add(stamp,40)
        self.assertFalse(s.active);s.advance(12);self.assertTrue(s.active)
        s.advance(13)
        saved=s.snapshot()
        restored=TriggerState(pps=2, mode='fixed', confirmations=2, recovery=600, state=saved)
        restored.advance(615);self.assertFalse(restored.active)

    def test_whole_vs_split_replay_and_hypothesis_isolation(self):
        initial=checkpoint();saved=deepcopy(initial)
        p=parse_plan(compile_plan('123456abcdef','detect-clean'))
        rows=[packet(102),packet(102.1,port=51000),packet(103),packet(103.1,port=51000)]
        all_rows=replay(p,rows,initial_state={ZONE:initial})
        first=replay(p,rows[:2],initial_state={ZONE:initial})
        second=replay(p,rows[2:],initial_state=first['state_after'])
        self.assertEqual(all_rows['dropped'],[False,True,False,True])
        self.assertEqual(all_rows['dropped'],first['dropped']+second['dropped'])
        self.assertEqual(all_rows['state_after'],second['state_after'])
        self.assertEqual(initial,saved)
        # Metric labels do not influence packet decisions.
        relabeled=[{**r,'suspect':bool(i%2),'suspect_attacks':{i}} for i,r in enumerate(rows)]
        self.assertEqual(replay(p,relabeled,initial_state={ZONE:initial})['dropped'],all_rows['dropped'])

    def test_detect_only_keeps_learning_without_dropping(self):
        initial=checkpoint(at=99,established=False,active=False)
        p=parse_plan(compile_plan('123456abcdef','detect-only'))
        rows=[packet(100,2,100,0),packet(100.01,18,200,101,inbound=False),packet(100.02)]
        r=replay(p,rows,initial_state={ZONE:initial})
        self.assertEqual(r['dropped'],[False,False,False])
        _, actions = bind_actions(p, r['state_after'])
        live = actions[0].states['connections']
        self.assertTrue(live.feed(packet(101))['established'])

    def test_future_checkpoint_is_rejected(self):
        state=checkpoint()
        state['sessions']['groups'][0]['generations'][0]['established_at']=102
        with self.assertRaisesRegex(ValueError,'future'):
            replay(parse_plan(compile_plan('123456abcdef','detect-clean')), [],
                   initial_state={ZONE:state})

    def test_public_W_contract_returns_numeric_ACK_and_business_rates(self):
        import dpkt,socket
        from verify.deployment import verify_plan
        from verify.tests.window_fixture import window_for
        initial=checkpoint()
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'current.pcap'
            with path.open('wb') as stream:
                writer=dpkt.pcap.Writer(stream,linktype=dpkt.pcap.DLT_RAW)
                for row in (packet(102),packet(102.1,port=51000)):
                    tcp=dpkt.tcp.TCP(sport=row['srcPort'],dport=80,seq=101,ack=201,flags=16)
                    ip=dpkt.ip.IP(src=socket.inet_aton(SOURCE),dst=socket.inet_aton(TARGET),p=6,data=tcp)
                    writer.writepkt(bytes(ip),ts=row['ts'])
            W=window_for(path,labels={'0':lambda ip:ip.data.sport==51000})
            W.update(time_range_Client_unix=[101,103],observer_state={ZONE:initial})
            def verify(window):
                return verify_plan(compile_plan('123456abcdef','detect-clean'),window=window,
                    suspicious=W['attack_detection']['evidence']['suspicious_packet_offsets'],
                    A=[{'name':'ACK','match':{'dstIP':TARGET,'proto':6,'srcPort':51000},'min_reduction':.99}],
                    B=[{'name':'business','match':{'dstIP':TARGET,'proto':6,'srcPort':50000},'max_loss':.01}])
            envelope=verify(W);result=envelope['verification']
            self.assertGreaterEqual(envelope['timing_ms']['effect_replay'],0)
            self.assertLessEqual(envelope['timing_ms']['effect_replay'],envelope['timing_ms']['effect'])
            self.assertTrue(result['passed'],result)
            self.assertEqual(result['effect']['model_reduction'],1.)
            self.assertEqual(result['effect']['business']['business']['model_loss_rate'],0.)
            W['observer_state'][ZONE]['watermark']=102.05
            self.assertFalse(verify(W)['verification']['passed'])


if __name__=='__main__':unittest.main()

"""Causal session, checkpoint and ACK replay invariants."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'local-knowledge'))
compile_plan = pytest.importorskip(
    'v2_ack_episode_observer_lease_r4',
    reason='Requires the external kt2 ACK compiler',
).compile_plan
from verify.effect.ack_state import ACKState
from verify.rules.native import parse_plan
from verify.effect.runtime import replay
from verify.effect.tcp_sessions import SessionTracker

TARGET='192.168.120.20';SOURCE='192.168.110.10';ZONE='pbx_oack123456abcdef'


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
    def test_orphan_ACK_never_creates_a_session(self):
        s=SessionTracker(TARGET)
        for i in range(10):self.assertFalse(s.feed(packet(100+i))['generation_observed'])
        self.assertEqual(s.snapshot()['groups'],[])

    def test_matching_handshake_ack_number_and_tuple_generation(self):
        s=SessionTracker(TARGET);handshake(s)
        self.assertTrue(s.feed(packet(101))['established'])
        self.assertFalse(s.feed(packet(102,ack=999999))['established'])
        s.feed(packet(103,2,10000,0))
        self.assertFalse(s.feed(packet(104,seq=10001,ack=30001))['established'])

    def test_sequence_wrap_is_supported(self):
        s=SessionTracker(TARGET)
        s.feed(packet(1,2,0xffffffff,0));s.feed(packet(2,18,0xffffffff,0,inbound=False))
        self.assertTrue(s.feed(packet(3,16,0,0))['established'])

    def test_rate_confirmation_and_quiet_expiry_survive_checkpoints(self):
        s=ACKState(TARGET,ZONE,alert_pps=2)
        for stamp in (10.1,10.2,11.1,11.2):s.feed(packet(stamp))
        self.assertFalse(s.active);s.advance(12);self.assertTrue(s.active)
        checkpoint=s.snapshot(13)
        restored=ACKState(TARGET,ZONE,checkpoint,alert_pps=2)
        restored.advance(615);self.assertFalse(restored.active)
        with self.assertRaises(ValueError):ACKState(TARGET,ZONE+'x',checkpoint,alert_pps=2)

    def test_whole_vs_split_replay_and_hypothesis_isolation(self):
        s=ACKState(TARGET,ZONE);handshake(s);s.active=True;s.first_trigger=100.02
        checkpoint=s.snapshot(101);saved=deepcopy(checkpoint)
        p=parse_plan(compile_plan('123456abcdef','detect-clean'))
        rows=[packet(102),packet(102.1,port=51000),packet(103),packet(103.1,port=51000)]
        all_rows=replay(p,rows,initial_state={ZONE:checkpoint})
        first=replay(p,rows[:2],initial_state={ZONE:checkpoint})
        second=replay(p,rows[2:],initial_state=first['state_after'])
        self.assertEqual(all_rows['dropped'],[False,True,False,True])
        self.assertEqual(all_rows['dropped'],first['dropped']+second['dropped'])
        self.assertEqual(all_rows['state_after'],second['state_after'])
        self.assertEqual(checkpoint,saved)
        # Metric labels do not influence packet decisions.
        relabeled=[{**r,'suspect':bool(i%2),'suspect_attacks':{i}} for i,r in enumerate(rows)]
        self.assertEqual(replay(p,relabeled,initial_state={ZONE:checkpoint})['dropped'],all_rows['dropped'])

    def test_detect_only_keeps_learning_without_dropping(self):
        s=ACKState(TARGET,ZONE);checkpoint=s.snapshot(99)
        p=parse_plan(compile_plan('123456abcdef','detect-only'))
        rows=[packet(100,2,100,0),packet(100.01,18,200,101,inbound=False),packet(100.02)]
        r=replay(p,rows,initial_state={ZONE:checkpoint})
        self.assertEqual(r['dropped'],[False,False,False])
        live=SessionTracker(TARGET,r['state_after'][ZONE]['sessions'])
        self.assertTrue(live.feed(packet(101))['established'])

    def test_future_checkpoint_is_rejected(self):
        s=ACKState(TARGET,ZONE);handshake(s);state=s.snapshot(101)
        state['sessions']['groups'][0]['generations'][0]['established_at']=102
        with self.assertRaisesRegex(ValueError,'future'):ACKState(TARGET,ZONE,state)

    def test_public_W_contract_returns_numeric_ACK_and_business_rates(self):
        import dpkt,socket
        from verify.deployment import verify_plan
        from verify.tests.window_fixture import window_for
        s=ACKState(TARGET,ZONE);handshake(s);s.active=True;s.first_trigger=100.02
        checkpoint=s.snapshot(101)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'current.pcap'
            with path.open('wb') as stream:
                writer=dpkt.pcap.Writer(stream,linktype=dpkt.pcap.DLT_RAW)
                for row in (packet(102),packet(102.1,port=51000)):
                    tcp=dpkt.tcp.TCP(sport=row['srcPort'],dport=80,seq=101,ack=201,flags=16)
                    ip=dpkt.ip.IP(src=socket.inet_aton(SOURCE),dst=socket.inet_aton(TARGET),p=6,data=tcp)
                    writer.writepkt(bytes(ip),ts=row['ts'])
            W=window_for(path,labels={'0':lambda ip:ip.data.sport==51000})
            W.update(time_range_Client_unix=[101,103],observer_state={ZONE:checkpoint})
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

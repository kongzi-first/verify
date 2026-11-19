"""Current-observation ACK state. No suspect/business labels drive this model."""
from collections import deque
from copy import deepcopy
import math

from .tcp_sessions import SessionTracker

SCHEMA = 'same-observer-ACK-state-1'


class ACKState:
    def __init__(self, target, observer_id, state=None, *, alert_pps=500, alert_kbps=200000):
        self.target,self.observer_id = target,observer_id
        self.pps,self.kbps = alert_pps,alert_kbps
        self.sessions = SessionTracker(target)
        self.bucket = None;self.packets = self.bytes = self.confirmed = 0
        self.active = False;self.first_trigger = None;self.below_since = None
        self.watermark = None
        if state is not None:
            if state.get('schema') != SCHEMA or state.get('observer_id') != observer_id or state.get('target') != target:
                raise ValueError('ACK initial state belongs to another observer/target')
            if state['alert_pps'] != alert_pps or state['alert_kbps'] != alert_kbps:
                raise ValueError('ACK initial rate state has different thresholds')
            self.sessions = SessionTracker(target,state['sessions'])
            for name in ('bucket','packets','bytes','confirmed','active','first_trigger','below_since','watermark'):
                setattr(self,name,deepcopy(state[name]))
            if (not isinstance(self.watermark,(int,float)) or not math.isfinite(self.watermark)
                    or type(self.bucket) is not int or self.bucket!=math.floor(self.watermark)
                    or any(type(v) is not int or v<0 for v in (self.packets,self.bytes,self.confirmed))
                    or self.confirmed>2 or type(self.active) is not bool):
                raise ValueError('Invalid ACK rate checkpoint')
            if self.sessions.watermark != self.watermark or self.first_trigger is not None and self.first_trigger>self.watermark:
                raise ValueError('ACK checkpoint contains future or inconsistent state')

    def snapshot(self, watermark=None):
        stamp = self.watermark if watermark is None else watermark
        if stamp is not None:self.advance(stamp)
        return {'schema':SCHEMA,'target':self.target,'observer_id':self.observer_id,
                'alert_pps':self.pps,'alert_kbps':self.kbps,
                **{name:deepcopy(getattr(self,name)) for name in
                   ('bucket','packets','bytes','confirmed','active','first_trigger','below_since','watermark')},
                'sessions':self.sessions.snapshot(stamp)}

    def _complete_bucket(self, end):
        above = self.packets >= self.pps or self.bytes*8/1000 >= self.kbps
        if above:
            self.confirmed = min(2,self.confirmed+1);self.below_since = None
            if self.confirmed == 2 and not self.active:
                self.active = True;self.first_trigger = end
        else:
            self.confirmed = 0
            if self.below_since is None:self.below_since = end
            # The current native readback exposes End=601. This is not a
            # permanent latch: long quiet periods expire the attack state.
            if end-self.below_since >= 600:self.active = False
        self.packets = self.bytes = 0

    def advance(self, stamp):
        if not isinstance(stamp,(int,float)) or not math.isfinite(stamp) or \
                self.watermark is not None and stamp<self.watermark:
            raise ValueError('ACK observation is out of order')
        current = math.floor(stamp)
        if self.bucket is None:self.bucket = current
        while self.bucket < current:
            self._complete_bucket(self.bucket+1);self.bucket+=1
        self.watermark = stamp

    def feed(self,row):
        stamp=row.get('ts_unix',row['ts']);self.advance(stamp)
        state=self.sessions.feed(row)
        # The registered experiment scope excludes FIN+ACK and SYN/RST. Other
        # TCP packets still reach the session observer in both directions.
        candidate = (row.get('dstIP')==self.target and row.get('proto')==6
                     and row.get('tcp_ack')==1 and not row.get('tcp_flags',0)&(2|4|1))
        if candidate:self.packets+=1;self.bytes+=row['size']
        return {**state,'candidate':candidate,'active':self.active,
                'first_trigger_unix':self.first_trigger}

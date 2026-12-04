"""Metering, rolling statistics and configurable activation/recovery."""
from collections import defaultdict, deque
import math


class TokenBucketState:
    def __init__(self, rate, capacity):
        if not math.isfinite(rate) or rate <= 0 or not math.isfinite(capacity) or capacity <= 0:
            raise ValueError('令牌速率和容量必须为正的有限值')
        self.rate, self.capacity = rate, capacity
        self.buckets = {}

    def try_consume(self, key, stamp, cost=1, *, allow_debt=False):
        tokens, previous = self.buckets.get(key, (self.capacity, stamp))
        tokens = min(self.capacity, tokens + max(0, stamp - previous) * self.rate)
        accepted = tokens >= cost or allow_debt and tokens > 0
        self.latest = {'tokens': tokens, 'cost': cost}
        self.buckets[key] = (tokens - cost if accepted else tokens, stamp)
        return accepted

    def reconfigure(self, rate=None, capacity=None, stamp=None):
        # Accrue with the old rate up to the configuration event, then switch.
        if stamp is not None:
            self.buckets = {key: (min(self.capacity, tokens + max(0, stamp - previous) * self.rate), stamp)
                            for key, (tokens, previous) in self.buckets.items()}
        if rate is not None:
            if rate <= 0 or not math.isfinite(rate): raise ValueError('速率必须为正的有限值')
            self.rate = rate
        if capacity is not None:
            if capacity <= 0 or not math.isfinite(capacity): raise ValueError('容量必须为正的有限值')
            self.capacity = capacity
            self.buckets = {key: (min(tokens, capacity), stamp)
                            for key, (tokens, stamp) in self.buckets.items()}


class WindowCounterState:
    def __init__(self, seconds=1):
        if seconds <= 0: raise ValueError('统计窗口必须大于0')
        self.seconds = seconds
        self.rows = defaultdict(deque)
        self.bytes = defaultdict(int)
        self.peak_packets = self.peak_bytes = 0

    def advance(self, stamp):
        for key in list(self.rows):
            queue = self.rows[key]
            while queue and stamp - queue[0][0] >= self.seconds:
                self.bytes[key] -= queue.popleft()[1]
            if not queue:
                del self.rows[key]
                self.bytes.pop(key, None)

    def add(self, key, stamp, size=0):
        self.advance(stamp)
        self.rows[key].append((stamp, size))
        self.bytes[key] += size
        count = len(self.rows[key])
        self.peak_packets = max(self.peak_packets, count)
        self.peak_bytes = max(self.peak_bytes, self.bytes[key])
        return count

    def count(self, key):
        return len(self.rows.get(key, ()))


class WindowStatisticState:
    """Identified observations that can be classified later, with period checks.

    An HTTP response can classify an earlier request without changing its time
    or counting a retransmission as another request. The same mechanism also
    supports ratios and consecutive completed measurement periods.
    """
    def __init__(self, seconds=1, cycles=1):
        self.seconds, self.cycles = seconds, cycles
        self.samples = defaultdict(dict)
        self.watermark = None
        self.completed = deque()

    def advance(self, stamp):
        if self.cycles > 1 and self.watermark is not None:
            for key, samples in self.samples.items():
                ends = sorted({(math.floor(row['at'] / self.seconds) + 1) * self.seconds for row in samples.values()})
                for end in ends:
                    if self.watermark < end <= stamp:
                        values = [self.measure(key, end - (i + 1) * self.seconds, end - i * self.seconds)
                                  for i in range(self.cycles)]
                        self.completed.append((key, end, values))
        self.watermark = stamp
        cutoff = stamp - self.seconds * (self.cycles + 1)
        for key in list(self.samples):
            self.samples[key] = {identity: item for identity, item in self.samples[key].items()
                                 if item['at'] > cutoff}
            if not self.samples[key]: del self.samples[key]

    def add(self, key, identity, stamp, *, matched=False, known=True):
        self.samples[key].setdefault(identity, {'at': stamp, 'matched': matched, 'known': known})

    def classify(self, key, identity, matched):
        if identity in self.samples.get(key, {}):
            self.samples[key][identity].update(matched=matched, known=True)

    def measure(self, key, start, end):
        rows = [row for row in self.samples.get(key, {}).values() if start <= row['at'] < end]
        return {'total': len(rows), 'matched': sum(row['matched'] for row in rows if row['known']),
                'unknown': sum(not row['known'] for row in rows)}

    def ready(self, key, stamp, predicate):
        if self.cycles == 1:
            return predicate(self.measure(key, stamp - self.seconds + 1e-12, stamp + 1e-12))
        end = math.floor(stamp / self.seconds) * self.seconds
        return all(predicate(self.measure(key, end - (i + 1) * self.seconds, end - i * self.seconds))
                   for i in range(self.cycles))


class TriggerState:
    """Rolling immediate trigger or completed fixed buckets with confirmation."""
    def __init__(self, pps=None, kbps=None, window=1, confirmations=1,
                 recovery=None, mode='rolling', state=None):
        if pps is None and kbps is None: raise ValueError('触发器需要至少一个阈值')
        if any(value is not None and (not math.isfinite(value) or value <= 0) for value in (pps, kbps)):
            raise ValueError('触发阈值必须为正的有限值')
        if mode not in {'rolling', 'fixed'}: raise ValueError('触发器模式必须为rolling或fixed')
        if window <= 0 or confirmations < 1: raise ValueError('触发窗口及确认次数无效')
        self.pps, self.kbps = pps, kbps
        self.window, self.confirmations, self.recovery, self.mode = window, confirmations, recovery, mode
        self.counter = WindowCounterState(window)
        self.bucket = None
        self.packets = self.bytes = self.confirmed = 0
        self.active = False
        self.first_trigger = self.above_since = self.below_since = self.watermark = None
        if state:
            for name in ('bucket', 'packets', 'bytes', 'confirmed', 'active',
                         'first_trigger', 'below_since', 'watermark'):
                setattr(self, name, state[name])
            self.above_since = state.get('above_since', self.first_trigger if self.active else None)

    def above(self, packets, size):
        return ((self.pps is not None and packets / self.window >= self.pps) or
                (self.kbps is not None and size * 8 / 1000 / self.window >= self.kbps))

    def _assess(self, above, stamp):
        if above:
            if self.above_since is None: self.above_since = stamp
            self.confirmed += 1
            self.below_since = None
            if self.confirmed >= self.confirmations:
                if not self.active: self.first_trigger = stamp
                self.active = True
        else:
            self.above_since = None
            self.confirmed = 0
            if self.below_since is None: self.below_since = stamp
            if self.recovery is not None and stamp - self.below_since >= self.recovery:
                self.active = False

    def advance(self, stamp):
        if self.watermark is not None and stamp < self.watermark:
            raise ValueError('状态事件必须按时间处理')
        if self.mode == 'fixed':
            bucket = math.floor(stamp / self.window)
            if self.bucket is None: self.bucket = bucket
            while self.bucket < bucket:
                self._assess(self.above(self.packets, self.bytes), (self.bucket + 1) * self.window)
                self.bucket += 1
                self.packets = self.bytes = 0
        else:
            self.counter.advance(stamp)
            if self.recovery is not None and not self.above(
                    self.counter.count('all'), self.counter.bytes.get('all', 0)):
                self._assess(False, stamp)
        self.watermark = stamp

    def add(self, stamp, size):
        self.advance(stamp)
        if self.mode == 'fixed':
            self.packets += 1
            self.bytes += size
            self.counter.add('all', stamp, size)
        else:
            self.counter.add('all', stamp, size)
            self._assess(self.above(self.counter.count('all'), self.counter.bytes['all']), stamp)

    def snapshot(self):
        return {name: getattr(self, name) for name in
                ('bucket', 'packets', 'bytes', 'confirmed', 'active',
                 'first_trigger', 'above_since', 'below_since', 'watermark')}

"""Scoped address lists with expiry and explicit rule ownership."""
from ...rules.matching import matches


class AddressListState:
    def __init__(self, entries=()):
        self.entries = [dict(entry) for entry in entries]

    def advance(self, stamp):
        for entry in self.entries:
            if 'ttl' in entry and 'expires_at' not in entry:
                entry['created_at'] = stamp
                entry['expires_at'] = stamp + entry['ttl']
        self.entries[:] = [entry for entry in self.entries
                           if entry.get('expires_at') is None or stamp < entry['expires_at']]

    def add(self, selector, stamp, *, ttl=None, owner=None, decision='drop', exempt=(), reason=''):
        self.entries.append({'match': dict(selector), 'created_at': stamp,
                             'expires_at': None if ttl is None else stamp + ttl,
                             'owner': owner, 'decision': decision, 'exempt': list(exempt), 'reason': reason})

    def remove(self, selector=None, owner=None):
        self.entries[:] = [entry for entry in self.entries
                           if not ((selector is None or entry['match'] == selector) and
                                   (owner is None or entry.get('owner') == owner))]

    def lookup(self, packet, stamp, *, active=None):
        self.advance(stamp)
        return next((entry for entry in reversed(self.entries)
                     if (active is None or active(entry)) and matches(packet, entry['match'])), None)

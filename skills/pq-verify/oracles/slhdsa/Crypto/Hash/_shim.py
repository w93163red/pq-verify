"""hashlib adapter exposing the pycryptodome Crypto.Hash API that fips205.py uses."""
import hashlib


class _Hash:
    def __init__(self, name, data=b''):
        self._h = hashlib.new(name)
        self._h.update(data)
        self._off = 0

    def update(self, data):
        self._h.update(data)
        return self

    def digest(self):
        return self._h.digest()

    def read(self, n):
        out = self._h.digest(self._off + n)[self._off:]
        self._off += n
        return out


def factory(name, truncated=None):
    def new(data=b'', truncate=None):
        if truncated and truncate:
            if truncate not in truncated:
                raise ValueError(truncate)
            return _Hash(truncated[truncate], data)
        return _Hash(name, data)
    return new

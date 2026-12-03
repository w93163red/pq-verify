from ._shim import factory
new = factory('sha512', {'224': 'sha512_224', '256': 'sha512_256'})

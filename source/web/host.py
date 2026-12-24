"""The website's version of ../host.py: encryption comes from the page's own script. Networks and pictures are handled in worker.js."""
from js import redactorCrypto
from pyodide.ffi import to_js


def derive(passphrase, salt):
    return redactorCrypto.derive(passphrase, to_js(salt)).to_bytes()


def encrypt(key, nonce, data):
    return redactorCrypto.encrypt(to_js(key), to_js(nonce), to_js(data)).to_bytes()


def decrypt(key, nonce, data):
    return redactorCrypto.decrypt(to_js(key), to_js(nonce), to_js(data)).to_bytes()


def copy_private(text):
    return False  # a web page can only use the browser's own clipboard

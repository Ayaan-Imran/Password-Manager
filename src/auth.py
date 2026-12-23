from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# [Future Task] Get parameters from vault.json
# [Future Task] Use the current base formulae to design the auth mechanism

def key_derivation_function(pwd:str, salt:bytes):
    """
    Returns the key derived from the password and salt using an argon2id algorithm.
    :param pwd: main component of the derivation
    :param salt: must be 16 bytes
    :return: a derived 32-byte key
    """

    if len(salt) != 16:
        raise ValueError("salt must be 16 bytes")

    return hash_secret_raw(
        secret=pwd.encode("utf-8"),
        salt=salt,
        time_cost=2,                  # iterations
        memory_cost=19456,            # ~19 MiB
        parallelism=1,
        hash_len=32,                  # 32 bytes
        type=Type.ID,                 # Argon2id
    )

def encrypt(text:bytes, key:bytes, nonce:bytes):
    """
    Encrypts text using the AES-256-GCM algorithm
    :param text: text to be encrypted
    :param key: key parameter for the AES-256-GCM algorithm
    :param nonce: nonce parameter for the AES-256-GCM algorithm
    :return: a byte output, encrypted text
    """

    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")

    if len(key) != 32:
        raise ValueError("key must be 32 bytes")

    try:
        return AESGCM(key).encrypt(nonce, text, associated_data=None)
    except InvalidTag:
        return False

def decrypt(ciphertext:bytes, key:bytes, nonce:bytes):
    """
    Decrypts ciphertext using the AES-256-GCM algorithm
    :param ciphertext: text to be decrypted
    :param key: key parameter in the AES-256-GCM algorithm
    :param nonce: nonce parameter in the AES-256-GCM algorithm
    :return: a byte output, decrypted text
    """

    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")

    if len(key) != 32:
        raise ValueError("key must be 32 bytes")

    try:
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data=None)
    except InvalidTag:
        return False
    except ValueError:
        return False

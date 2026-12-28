import base64
import binascii
import json
from os import path, urandom, remove, rename
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Vault Initialisation Functions
def create_vault(master_pwd: str, bypass: bool = False):
    """
    Creates a vault.json file with respect to a master password. This is an initialisation function.
    :param master_pwd: master password for vault encryption
    :param bypass: overwrite the vault.json file if set to true
    :return: A boolean value: False if vault already exists and bypass mode is not active and True when the process succeeds
    """
    if path.exists("vault.json") and not bypass:
        return False

    salt = urandom(16)
    nonce_v = urandom(12)
    nonce_k = urandom(12)

    memory_cost = 19456
    iterations = 2
    parallelism = 1

    key_encryption_key = key_derivation_function(
        master_pwd,
        salt,
        time_cost=iterations,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    data_encryption_key = urandom(32)
    encrypted_dek = encrypt(data_encryption_key, key_encryption_key, nonce_k)

    empty_vault = json.dumps({}, ensure_ascii=False).encode("utf-8")
    encrypted_empty_vault_content = encrypt(empty_vault, data_encryption_key, nonce_v)

    data = {
        "version": 1,
        "kdf": {
            "algorithm": "argon2id",
            "salt": base64.b64encode(salt).decode("utf-8"),
            "memory_cost": memory_cost,
            "iterations": iterations,
            "parallelism": parallelism,
        },
        "vault_encryption": {
            "algorithm": "AES-256-GCM",
            "nonce": base64.b64encode(nonce_v).decode("utf-8"),
            "ciphertext": base64.b64encode(encrypted_empty_vault_content).decode("utf-8"),
        },
        "key_encryption": {
            "algorithm": "AES-256-GCM",
            "nonce": base64.b64encode(nonce_k).decode("utf-8"),
            "encrypted_dek": base64.b64encode(encrypted_dek).decode("utf-8"),
        },
    }

    with open("vault.json", "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    return True

def get_vault_content():
    """
    :return: False if vault does not exist or is in the wrong format, None if the vault's data fields are in the wrong format, and a dictionary if everything goes smoothly
    """

    def is_int(value):
        return isinstance(value, int) and not isinstance(value, bool)

    def is_str(value):
        return isinstance(value, str)

    try:
        with open("vault.json", "r", encoding="utf-8") as file:
            data = json.load(file)

            # Check if all data fields exist
            if not isinstance(data, dict) or len(data) != 4:
                return None

            expected_top_keys = {"version", "kdf", "vault_encryption", "key_encryption"}
            if set(data.keys()) != expected_top_keys:
                return None

            if not is_int(data["version"]):
                return None

            kdf = data["kdf"]
            if not isinstance(kdf, dict) or len(kdf) != 5:
                return None
            if set(kdf.keys()) != {
                "algorithm",
                "salt",
                "memory_cost",
                "iterations",
                "parallelism",
            }:
                return None
            if not (
                is_str(kdf["algorithm"])
                and is_str(kdf["salt"])
                and is_int(kdf["memory_cost"])
                and is_int(kdf["iterations"])
                and is_int(kdf["parallelism"])
            ):
                return None

            vault_enc = data["vault_encryption"]
            if not isinstance(vault_enc, dict) or len(vault_enc) != 3:
                return None
            if set(vault_enc.keys()) != {"algorithm", "nonce", "ciphertext"}:
                return None
            if not (
                is_str(vault_enc["algorithm"])
                and is_str(vault_enc["nonce"])
                and is_str(vault_enc["ciphertext"])
            ):
                return None

            key_enc = data["key_encryption"]
            if not isinstance(key_enc, dict) or len(key_enc) != 3:
                return None
            if set(key_enc.keys()) != {"algorithm", "nonce", "encrypted_dek"}:
                return None
            if not (
                is_str(key_enc["algorithm"])
                and is_str(key_enc["nonce"])
                and is_str(key_enc["encrypted_dek"])
            ):
                return None

            return data

    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return False

# Security Functions
def key_derivation_function(pwd:str, salt:bytes, time_cost:int | None = None, memory_cost:int | None = None, parallelism:int | None = None):
    """
    Returns the key derived from the password and salt using an argon2id algorithm.
    :param pwd: main component of the derivation
    :param salt: must be 16 bytes
    :return: a derived 32-byte key
    """
    if len(salt) != 16:
        raise ValueError("salt must be 16 bytes")

    resolved_time_cost = 2
    resolved_memory_cost = 19456
    resolved_parallelism = 1

    vault = get_vault_content()
    if isinstance(vault, dict):
        kdf = vault["kdf"]
        resolved_time_cost = kdf["iterations"]
        resolved_memory_cost = kdf["memory_cost"]
        resolved_parallelism = kdf["parallelism"]

    return hash_secret_raw(
        secret=pwd.encode("utf-8"),
        salt=salt,
        time_cost=resolved_time_cost,
        memory_cost=resolved_memory_cost,
        parallelism=resolved_parallelism,
        hash_len=32,
        type=Type.ID,
    )

def encrypt(text: bytes, key: bytes, nonce: bytes):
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

    return AESGCM(key).encrypt(nonce, text, associated_data=None)

def decrypt(ciphertext: bytes, key: bytes, nonce: bytes):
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
    except (InvalidTag, ValueError):
        return False

def authenticate(master_pwd: str):
    """
    Authenticate against the stored vault using the master password
    :param master_pwd: used to derive the key encryption key
    :return: [data_encryption_key, nonce_v, vault_dict], or False if auth/validation fails
    """

    data = get_vault_content()
    if not isinstance(data, dict):
        return False

    try:
        salt = base64.b64decode(data["kdf"]["salt"], validate=True)
        enc_dek = base64.b64decode(data["key_encryption"]["encrypted_dek"], validate=True)
        nonce_k = base64.b64decode(data["key_encryption"]["nonce"], validate=True)
    except (binascii.Error, ValueError, KeyError, TypeError):
        return False

    key_encryption_key = key_derivation_function(master_pwd, salt)
    data_encryption_key = decrypt(enc_dek, key_encryption_key, nonce_k)

    # Wrong master password | Vault was tampered with
    if data_encryption_key is False:
        return False

    # Validate that the vault encryption fields are present and non-empty
    try:
        ciphertext_b64 = data["vault_encryption"]["ciphertext"]
        nonce_v_b64 = data["vault_encryption"]["nonce"]
    except (KeyError, TypeError):
        return False

    if not ciphertext_b64 or not nonce_v_b64:
        return False

    try:
        ciphertext = base64.b64decode(ciphertext_b64, validate=True)
        nonce_v = base64.b64decode(nonce_v_b64, validate=True)
    except (binascii.Error, ValueError):
        return False

    content = decrypt(ciphertext, data_encryption_key, nonce_v)
    if content is False:
        return False

    # Decode and validate JSON syntax / dictionary structure (tamper check)
    REQUIRED_ENTRY_KEYS = {"title", "username", "password"}
    ALLOWED_ENTRY_KEYS = {"title", "username", "password", "urls", "notes"}
    ENTRY_URLS_KEY = "urls"
    ENTRY_NOTES_KEY = "notes"

    try:
        vault_dict = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
        return False

    if len(vault_dict) == 0:
        # Empty vault should also be allowed as it could represent a newly created vault
        return [data_encryption_key, nonce_v, vault_dict]

    uids = [key for key in vault_dict.keys()]
    seen_uids = []
    for uid, entry in vault_dict.items():
        if not isinstance(uid, str) or not uid.strip():
            return False

        if not isinstance(entry, dict):
            return False

        if not (4 <= len(entry) <= 5):
            return False

        keys = set(entry.keys())
        if not REQUIRED_ENTRY_KEYS.issubset(keys):
            return False
        if not keys.issubset(ALLOWED_ENTRY_KEYS):
            return False
        if ENTRY_URLS_KEY not in entry:
            return False

        for field in REQUIRED_ENTRY_KEYS:
            val = entry[field]
            if not isinstance(val, str) or not val.strip():
                return False

        urls = entry[ENTRY_URLS_KEY]
        if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
            return False

        if ENTRY_NOTES_KEY in entry and not isinstance(entry[ENTRY_NOTES_KEY], str):
            return False

        if uid in seen_uids:
            return False
        else:
            seen_uids.append(uid)

    return [data_encryption_key, nonce_v, vault_dict]

# Vault Editing Functions
def _verify(master_pwd:str, title:str, username:str, password:str, urls:list[str]=None, notes:str=None):
    if not isinstance(master_pwd, str) or not isinstance(title, str) or not isinstance(username, str) or not isinstance(password, str):
        raise TypeError("Invalid parameter/s passed with an invalid type")

    updated_urls = []
    if urls is not None:
        if not isinstance(urls, list):
            raise TypeError("Invalid parameter passed, urls must be a list object")

        for i in urls:
            if not isinstance(i, str):
                raise TypeError("Invalid parameter urls passed containing non string objects")
            elif i.strip() != "":
                updated_urls.append(i)

    if notes is None:
        notes = ""
    elif not isinstance(notes, str):
        raise TypeError("Invalid parameter notes passed with an invalid type")

    return {
        "master_pwd": master_pwd,
        "title": title,
        "username": username,
        "password": password,
        "urls": updated_urls,
        "notes": notes
    }

def add_pwd_entry(master_pwd:str, title:str, username:str, password:str, urls:list[str]=None, notes:str=None):
    """
    Authenticate with the master password, append a new credential entry to the vault, re-encrypt the vault contents, and atomically update ``vault.json``
    :param master_pwd: Master password used to authenticate and unlock the vault.
    :param title: Display label or name for the password entry.
    :param username: Account username or login identifier for the entry.
    :param password: Secret password to store in the entry.
    :param urls: Optional list of URLs associated with the entry.
    :param notes: Optional free-text notes for the entry, cannot be blank
    :return: ``True`` if the vault file was updated successfully, or ``False`` if authentication fails or writing the temporary vault file does not complete.
    """

    # Process and clean parameters
    parameters = _verify(master_pwd, title, username, password, urls, notes)
    master_pwd = parameters["master_pwd"]
    title = parameters["title"]
    username = parameters["username"]
    password = parameters["password"]
    urls = parameters["urls"]
    notes = parameters["notes"]

    auth_result = authenticate(master_pwd)
    if auth_result is False:
        return False

    # Create a UID for this new password entry
    uids = auth_result[2].keys()
    random_uid = base64.b64encode(urandom(8)).decode("utf-8")
    for uid in uids:
        if random_uid != uid:
            break
        random_uid = base64.b64encode(urandom(8)).decode("utf-8")

    # Create password entry dictionary
    vault_dict = auth_result[2]
    vault_dict[random_uid] = {
        "title": title,
        "username": username,
        "password": password,
        "urls": urls
    }
    if notes.strip() != "":
        vault_dict[random_uid]["notes"] = notes

    # Encrypt vault dictionary
    encrypted_vault_content = encrypt(
        json.dumps(vault_dict).encode("utf-8"),
        auth_result[0],
        auth_result[1]
    )

    b64_encrypted_vault_content = base64.b64encode(encrypted_vault_content).decode("utf-8")

    # Update the vault file
    with open("vault.json", "r", encoding="utf-8") as file:
        data = json.load(file)

    data["vault_encryption"]["ciphertext"] = b64_encrypted_vault_content

    is_file_updated = False
    with open("vault_temp.json", "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)
        is_file_updated = True

    if is_file_updated:
        remove("vault.json")
        rename("vault_temp.json", "vault.json")
    else:
        return False

    return True

def delete_pwd_entry(master_pwd:str, entry_uid:str):
    # Check if the master password is correct
    auth_result = authenticate(master_pwd)

    if auth_result is False:
        return False

    # Remove the password if it exists
    data = auth_result[2]
    if entry_uid in data:
        data.pop(entry_uid)
    else:
        return False

    # Update the vault
    encrypted_vault_content = json.dumps(data).encode("utf-8")
    encrypted_vault_content = encrypt(encrypted_vault_content, auth_result[0], auth_result[1])
    encrypted_vault_content = base64.b64encode(encrypted_vault_content).decode("utf-8")

    with open("vault.json", "r", encoding="utf-8") as file:
        data = json.load(file)

    data["vault_encryption"]["ciphertext"] = encrypted_vault_content

    is_file_updated = False
    with open("vault_temp.json", "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)
        is_file_updated = True

    if is_file_updated:
        remove("vault.json")
        rename("vault_temp.json", "vault.json")

    return True
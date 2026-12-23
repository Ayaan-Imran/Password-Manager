import json
import base64
from os import urandom, path
import auth

def create_vault(master_pwd:str, bypass:bool = False):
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

    key_encryption_key = auth.key_derivation_function(master_pwd, salt)
    data_encryption_key = urandom(32)
    encrypted_dek = auth.encrypt(data_encryption_key, key_encryption_key, nonce_k)

    data = {
        "version": 1,

        "kdf": {
            "algorithm": "argon2id",
            "salt": base64.b64encode(salt).decode("utf-8"),
            "memory_cost": 19456,
            "iterations": 2,
            "parallelism": 1
        },

        "vault_encryption": {
            "algorithm": "AES-256-GCM",
            "nonce": base64.b64encode(nonce_v).decode("utf-8"),
            "ciphertext": ""
        },

        "key_encryption": {
            "algorithm": "AES-256-GCM",
            "nonce": base64.b64encode(nonce_k).decode("utf-8"),
            "encrypted_dek": base64.b64encode(encrypted_dek).decode("utf-8")
        }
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
            if set(kdf.keys()) != {"algorithm", "salt", "memory_cost", "iterations", "parallelism",}:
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

    except FileNotFoundError:
        return False
    except json.JSONDecodeError:
        return False
    except OSError:
        return False

print(get_vault_content())
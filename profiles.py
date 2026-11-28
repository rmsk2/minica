DEFAULT_PROFILE_NAME = "RSA4K-RSA3K"

class GenPKeyParams:
    def __init__(self, algorithm, pkeyopts=()):
        self._algorithm = algorithm
        self._pkeyopts = pkeyopts

    def get_gen_command(self, key_file, password=None):
        cmd = ["openssl", "genpkey", "-algorithm", self._algorithm]
        for opt in self._pkeyopts:
            cmd += ["-pkeyopt", opt]
        cmd += ["-out", key_file]
        if password is not None:
            cmd += ["-pass", f"pass:{password}", "-aes256"]
        return cmd


class Profile:
    def __init__(self):
        self._root_key_spec = None
        self._ee_key_spec = None
        self._root_hash = None
        self._ee_hash = None

    @property
    def root_key_spec(self):
        return self._root_key_spec

    @property
    def ee_key_spec(self):
        return self._ee_key_spec

    @property
    def root_hash(self):
        return self._root_hash

    @property
    def ee_hash(self):
        return self._ee_hash

    def get_server_key_usages(self):
        return "digitalSignature"

    def get_client_key_usages(self):
        return "digitalSignature"

    def get_mail_auth_key_usages(self):
        return "digitalSignature"

    def get_mail_enc_key_usages(self):
        return "keyEncipherment"

    def get_mail_encauth_key_usages(self):
        return f"{self.get_mail_auth_key_usages()},{self.get_mail_enc_key_usages()}"

    def key_gen_factory(self, root_flag):
        pass

    @staticmethod
    def name():
        return "Default"


class Rsa4k(Profile):
    def __init__(self):
        super().__init__()
        self._root_key_spec = 4096
        self._ee_key_spec = 3072
        self._root_hash = "sha384"
        self._ee_hash = "sha256"

    def get_server_key_usages(self):
        return "digitalSignature,keyEncipherment"

    def key_gen_factory(self, root_flag):
        if root_flag:
            return GenPKeyParams('RSA', [f"rsa_keygen_bits:{self.root_key_spec}", "rsa_keygen_pubexp:65537"])
        else:
            return GenPKeyParams('RSA', [f"rsa_keygen_bits:{self.ee_key_spec}", "rsa_keygen_pubexp:65537"])

    @staticmethod
    def name():
        return DEFAULT_PROFILE_NAME


class Ecdsa_384_256(Profile):
    def __init__(self):
        super().__init__()
        self._root_key_spec = "secp384r1"
        self._ee_key_spec = "prime256v1"
        self._root_hash = "sha384"
        self._ee_hash = "sha256"

    def key_gen_factory(self, root_flag):
        if root_flag:
            return GenPKeyParams('EC', [f"ec_paramgen_curve:{self.root_key_spec}"])
        else:
            return GenPKeyParams('EC', [f"ec_paramgen_curve:{self.ee_key_spec}"])

    def get_mail_enc_key_usages(self):
        return "keyAgreement"
        
    @staticmethod
    def name():
        return "P384-P256"


class MlDsa_87_65(Profile):
    def __init__(self):
        super().__init__()
        self._root_key_spec = "ML-DSA-87"
        self._ee_key_spec = "ML-DSA-65"
        self._root_hash = None
        self._ee_hash = None

    def key_gen_factory(self, root_flag):
        if root_flag:
            return GenPKeyParams(self.root_key_spec)
        else:
            return GenPKeyParams(self.ee_key_spec)

    def get_mail_enc_key_usages(self):
        return None

    def get_mail_encauth_key_usages(self):
        return None

    @staticmethod
    def name():
        return "ML-DSA-87-65"


def get_registered_profile(name):
    if name == Rsa4k.name():
        return Rsa4k()
    elif name == Ecdsa_384_256.name():
        return Ecdsa_384_256()
    elif name == MlDsa_87_65.name():
        return MlDsa_87_65()
    else:
        return None
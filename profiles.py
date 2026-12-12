DEFAULT_PROFILE_NAME = "RSA4K-RSA3K"
RSA_PROFILE_EQUAL = "RSA4K-RSA4K"
ECDSA_PROFILE = "P384-P256"
ECDSA_PROFILE_EQUAL = "P384-P384"
ECDSA_PROFILE_HI = "P521-P384"
MLDSA_PROFILE = "ML-DSA-87-65"
MLDSA_PROFILE_LO = "ML-DSA-65-44"
MLDSA_PROFILE_EQUAL = "ML-DSA-65-65"
PQC_MIXED = "SLH-192-ML-65"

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
    def __init__(self, name):
        self._root_key_spec = None
        self._ee_key_spec = None
        # This hash is used to sign end entity certificates, CRLs and the root's certificate with the private key of the root
        self._root_hash = None
        # This hash is used to self sign the CSRs with the private keys of end entity certificates
        self._ee_hash = None
        self._name = name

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
        raise NotImplementedError

    @property
    def name(self):
        return self._name


class RsaBase(Profile):
    def __init__(self, name, root_key_size, ee_key_size, root_hash, ee_hash):
        super().__init__(name)
        self._root_key_spec = root_key_size
        self._ee_key_spec = ee_key_size
        self._root_hash = root_hash
        self._ee_hash = ee_hash

    def get_server_key_usages(self):
        return "digitalSignature,keyEncipherment"

    def key_gen_factory(self, root_flag):
        if root_flag:
            return GenPKeyParams('RSA', [f"rsa_keygen_bits:{self.root_key_spec}", "rsa_keygen_pubexp:65537"])
        else:
            return GenPKeyParams('RSA', [f"rsa_keygen_bits:{self.ee_key_spec}", "rsa_keygen_pubexp:65537"])


class EcdsaBase(Profile):
    def __init__(self, name, root_curve, ee_curve, root_hash, ee_hash):
        super().__init__(name)
        self._root_key_spec = root_curve
        self._ee_key_spec = ee_curve
        self._root_hash = root_hash
        self._ee_hash = ee_hash

    def key_gen_factory(self, root_flag):
        if root_flag:
            return GenPKeyParams('EC', [f"ec_paramgen_curve:{self.root_key_spec}"])
        else:
            return GenPKeyParams('EC', [f"ec_paramgen_curve:{self.ee_key_spec}"])

    def get_mail_enc_key_usages(self):
        return "keyAgreement"


class PqcSigOnlyIntrinsicHash(Profile):
    def __init__(self, name, root_parms, ee_parms):
        super().__init__(name)
        self._root_key_spec = root_parms
        self._ee_key_spec = ee_parms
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


ALL_PROFILES = {}

def register_profile(profile):
    if profile.name in ALL_PROFILES:
        raise ValueError(f"Duplicate profile name {profile.name}")

    ALL_PROFILES[profile.name] = profile


register_profile(RsaBase(DEFAULT_PROFILE_NAME, 4096, 3072, "sha256", "sha256"))
register_profile(RsaBase(RSA_PROFILE_EQUAL, 4096, 4096, "sha384", "sha384"))
register_profile(EcdsaBase(ECDSA_PROFILE, "secp384r1", "prime256v1", "sha384", "sha256"))
register_profile(EcdsaBase(ECDSA_PROFILE_EQUAL, "secp384r1", "secp384r1", "sha384", "sha384"))
register_profile(EcdsaBase(ECDSA_PROFILE_HI, "secp521r1", "secp384r1", "sha512", "sha384"))
register_profile(PqcSigOnlyIntrinsicHash(MLDSA_PROFILE, "ML-DSA-87", "ML-DSA-65"))
register_profile(PqcSigOnlyIntrinsicHash(MLDSA_PROFILE_EQUAL, "ML-DSA-65", "ML-DSA-65"))
register_profile(PqcSigOnlyIntrinsicHash(MLDSA_PROFILE_LO, "ML-DSA-65", "ML-DSA-44"))
register_profile(PqcSigOnlyIntrinsicHash(PQC_MIXED, "SLH-DSA-SHA2-192s", "ML-DSA-65"))


def get_registered_profile(name):
    if name in ALL_PROFILES.keys():
        return ALL_PROFILES[name]
    else:
        return None


def get_all_profiles():
    return ALL_PROFILES.keys()
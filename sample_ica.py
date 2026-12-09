import minica
import base64
import secrets


CA_NAME = "Root"
ICA_NAME = "Intermediate"
CA_ORG = "Test Org"

ROOT_GETTER = "auto-root"
CA_GETTER = "auto-ca"

CA_VALID_DAYS = 2 * 365
ADD_NO_CDP = False
USE_MODERN_ALGOS = False
DO_NOT_WRITE_ROOT = None
SPLIT_PEM = True

def divider():
    print("----------------------------------------------------------------------------------------")    


class SecretHolder:
    def __init__(self):
        self._secret = ""

    def new_secret(self, type):
        if type == minica.SEC_TYPE_CA:
            self._secret = minica.SecretGetterRepo.type_new_secret(type)
            return self._secret
        else:
            raw = secrets.token_bytes(minica.PKCS12_PW_BYTES)
            pw_b = base64.b64encode(raw, b"!$")
            pw = pw_b.decode('ascii').rstrip("=")
            print(f"PFX password: {pw}")
            return pw

    def existing_secret(self, type):
        return self._secret


try:
    pw_root = SecretHolder()
    pw_intermediate = SecretHolder()

    generator = minica.NewCommand()
    server_issuer = minica.NewServerCommand()
    cross_certer = minica.CrossCertCommand()

    # Setup secret caching
    minica.REPO.add(CA_GETTER, pw_intermediate.existing_secret, pw_intermediate.new_secret)
    minica.REPO.use_new_getters(ROOT_GETTER, pw_root.existing_secret, pw_root.new_secret)
    divider()

    # Create root CA
    generator.make_new(CA_NAME, CA_ORG, f"{CA_NAME}.crt", minica.profiles.ECDSA_PROFILE_HI)
    divider()

    # Create intermediate CA
    minica.REPO.current = CA_GETTER
    generator.make_new(ICA_NAME, CA_ORG, DO_NOT_WRITE_ROOT, minica.profiles.ECDSA_PROFILE_EQUAL)
    divider()

    # Create intermediate CA certificate
    minica.REPO.current = ROOT_GETTER
    cross_certer.make_cross_cert(CA_NAME, ICA_NAME, f"{ICA_NAME}.crt", CA_VALID_DAYS, ADD_NO_CDP)
    minica.REPO.current = CA_GETTER
    divider()

    # Issue two server certificates from the intermediate
    server_issuer.make_server_cert(ICA_NAME, ["server1", "server1.test.com"], "server1", "server1.pfx", ADD_NO_CDP, SPLIT_PEM, USE_MODERN_ALGOS)    
    divider()

    server_issuer.make_server_cert(ICA_NAME, ["server2.test.com"], "server2", "server2.pfx", ADD_NO_CDP, SPLIT_PEM, USE_MODERN_ALGOS)
except Exception as e:
    print(e)
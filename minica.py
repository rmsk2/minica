#!/usr/bin/python3

import sys
import getpass
import os
import os.path
import configparser
import pathlib
import traceback
import argparse
import shutil
import subprocess
import secrets
import base64
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from cryptography import x509
from cryptography.x509.oid import NameOID

import profiles

ERR_OK = 0
ERR_NOT_OK = 100
PROG_VERSION = "1.3.0"

SEC_TYPE_CA = "CA"
SEC_TYPE_P12 = "PKCS#12"

HIGHLIGHT_START = "\033[1;31m"
HIGHLIGHT_END = "\033[0m"

PROFILE = profiles.get_registered_profile(profiles.DEFAULT_PROFILE_NAME)

# Change here to suit your needs
###############################################
#
# certificate and CRL contents
#
END_ENTITY_VALID_DAYS = 365
ROOT_VALID_YEARS = 5
ROOT_SERIAL = 1
CRL_VALID_DAYS = 30
DEFAULT_COUNTRY = 'DE'
DEFAULT_OU = 'Users'
CDP_URL = 'http://test/ca/crl.crl'
#
# Program config
#
CA_BASE_DIR = './CADATA/'
# Use this timedelta to check for certs which are soon to expire
EXPIRY_WARNING = timedelta(weeks=4)
# Name of optional environment variable which specifies path to base dir if set
CA_ENV = 'MINICA_DIR'
# Name of optional environment variable which can be used to set the profile
CA_PROFILE = 'MINICA_PROFILE'
# Name of optional environment variable which can be used to set the CDP_URL
CA_CDP_ENV = 'MINICA_CDP'
SHOW_OPENSSL_OUTPUT = False
SHOW_PROG_OUTPUT = True
###############################################



class SSLCAException(Exception):
    def __init__(self, args):
        Exception.__init__(self, args)    


class INIFile:
    def __init__(self, section_list = None):
        if section_list == None:
            section_list = []
        
        self.__sections = section_list
    
    def __write_section(self, section, file):
        sect_name, data = section
        string_data = ''
        
        if sect_name != None:
            string_data += f'[ {sect_name} ]\n'
        
        for i in data:
            string_data += f'{i[0]} = {i[1]}\n'
        
        string_data += '\n'
        
        file.write(string_data.encode('ascii'))
    
    def add_section(self, section):
        self.__sections.append(section)
    
    def set_sections(self, section_list):
        self.__sections = section_list
    
    @staticmethod
    def get_std_sections(ca_name):
        ini = INIFile([])
        
        ca_section = []
        ca_section.append(('dir', CA_HOME_DIRECTORY / ca_name))
        ca_section.append(('new_certs_dir','$dir/certs'))
        ca_section.append(('crl_dir', '$dir/crls'))
        ca_section.append(('database', '$dir/private/index.txt'))
        ca_section.append(('certificate', '$dir/private/CAcert.pem'))
        ca_section.append(('serial', '$dir/private/serial.txt'))
        ca_section.append(('crl', '$dir/crls/crl.pem'))
        ca_section.append(('crlnumber','$dir/crls/crlnumber.txt'))
        ca_section.append(('crl_extensions', 'crl_ext'))
        ca_section.append(('private_key', '$dir/private/CAkey.pem'))
        ca_section.append(('RANDFILE', '$dir/private/.rand'))
        ca_section.append(('default_days', END_ENTITY_VALID_DAYS))
        ca_section.append(('default_crl_days', CRL_VALID_DAYS))
        if PROFILE.root_hash != None:
            ca_section.append(('default_md', PROFILE.root_hash))
        ca_section.append(('unique_subject', 'no'))
        ca_section.append(('preserve', 'no'))
        ca_section.append(('policy', 'policy_std'))
        ini.add_section(('CA_default', ca_section))
        
        policy_section = []
        policy_section.append(('countryName', 'match'))
        policy_section.append(('organizationName', 'match'))
        policy_section.append(('commonName', 'supplied'))
        policy_section.append(('emailAddress', 'optional'))
        policy_section.append(('organizationalUnitName', 'optional'))
        ini.add_section(('policy_std', policy_section))
        
        crl_ext_section = []
        crl_ext_section.append(('authorityKeyIdentifier', 'keyid:always'))
        ini.add_section(('crl_ext', crl_ext_section))

        return ini
    
    @staticmethod
    def read_key(file_name, section, key):
        config = configparser.ConfigParser()
        
        res = config.read(file_name)
        if len(res) != 1:
            raise(SSLCAException(f'Unable to read key "{key}" in section "{section}" from config "{file_name}"'))
        
        return config.get(" " + section + " ", key)            
    
    def write(self, out_file_name):
        with open(out_file_name, "wb") as file:                
            for section in self.__sections:
                self.__write_section(section, file)


class CmdExecutor:
    def __init__(self, allow_output = SHOW_OPENSSL_OUTPUT):
        self._error_str = ""
        self._allow_output = allow_output

    @property
    def allow_output(self):
        return self._allow_output
    
    @allow_output.setter
    def allow_output(self, value):
        self._allow_output = value

    @property
    def exception_str(self):
        return self._error_str

    @exception_str.setter
    def exception_str(self, value):
        self._error_str = value

    def execute_command(self, command):
        if not isinstance(command, list):
            raise(SSLCAException("Wrong format for command arguments"))

        #print(" ".join(map(lambda x: str(x), command)))

        out_channel = None
        
        if not self.allow_output:
            out_channel = subprocess.DEVNULL

        ret_code = subprocess.call(command, shell=False, stdout=out_channel, stderr=out_channel)
        if ret_code != 0:
            raise(SSLCAException(self.exception_str))


class SecretGetterRepo:
    def __init__(self):
        self.reset()

    def add(self, id, get_f, get_new_f):
        self._repo[id] = (get_f, get_new_f)
    
    @property
    def current(self):
        return self._current

    @current.setter
    def current(self, value):
        self._current = value

    def get_current(self):
        return self._repo[self.current]

    def use_new_getters(self, id, get_f, get_new_f):
        self.add(id, get_f, get_new_f)
        self.current = id

    def reset(self):
        self._repo = {}
        self.current = "default"
        self.add("default", SecretGetterRepo.type_existing_secret, SecretGetterRepo.type_new_secret)
        self.add("auto", SecretGetterRepo.alternate_existing_secret, SecretGetterRepo.alternate_new_secret)

    @staticmethod
    def alternate_new_secret(type):
        if type == SEC_TYPE_CA:
            return SecretGetterRepo.type_new_secret(SEC_TYPE_CA)
        else:
            raw = secrets.token_bytes(12)
            pw_b = base64.b64encode(raw, b"!$")
            pw = pw_b.decode('ascii')
            print(f"PFX password: {pw}")
            return pw

    @staticmethod
    def alternate_existing_secret(type):
        return SecretGetterRepo.type_existing_secret(type)

    @staticmethod
    def type_new_secret(type):
        pass1 = getpass.getpass(f'{type} Password: ')
        pass2 = getpass.getpass(f'{type} Password (verification): ')
        
        if pass1 != pass2:
            raise(SSLCAException('Passwords different. Aborting!'))
        
        return pass1
    
    @staticmethod
    def type_existing_secret(type):
        return getpass.getpass(f'{type} Password: ')


REPO = SecretGetterRepo()


class Command:
    def __init__(self, command_string, print_messages = SHOW_PROG_OUTPUT):
        self.command = command_string
        self.__help_string = ""
        self.__do_print = print_messages

    def recognize(self, args):
        if len(args) != 0:
            result = args[0] == self.command
        else:
            result = False
        
        return result

    def report(self, message):
        if self.__do_print:
            print(message)

    def get_new_secret_func(self, type):
        return REPO.get_current()[1](type)

    def get_secret_func(self, type):
        return REPO.get_current()[0](type)

    @staticmethod    
    def print_exception(e):
        if 'MINICA_VERB' in os.environ.keys():
            traceback.print_exc()
        else:
            print(e)

    def process(self, args):
        result = ERR_OK
        
        try:
            self.proc_int(args)
        except Exception as e:
            Command.print_exception(e)
            result = ERR_NOT_OK
        except KeyboardInterrupt as e:
            Command.print_exception(e)
            result = ERR_NOT_OK

        return result

    @staticmethod
    def check_profile(ca_dir):
        if (CA_HOME_DIRECTORY / ca_dir / 'profile.txt').exists():
            profile_name = (CA_HOME_DIRECTORY / ca_dir / 'profile.txt').read_text().strip()
            if profile_name != PROFILE.name:
                raise SSLCAException(f"The CA was created with the profile {profile_name} and can not be used with {PROFILE.name}")
        else:
            if PROFILE.name != profiles.DEFAULT_PROFILE_NAME:
                raise SSLCAException(f"The CA was created with the profile {profiles.DEFAULT_PROFILE_NAME} and can not be used with {PROFILE.name}")
    
    @property
    def help_msg(self):
        return self.__help_string

    @help_msg.setter
    def help_msg(self, value):
        self.__help_string = value


class HelpCommand(Command):
    def __init__(self):
        super().__init__('help')
        self.commands = []
        self.help_msg = '       help The help command has no options\n'
    
    def set_commands(self, command_list):
        self.commands = command_list
    
    def recognize(self, args):
        return True
    
    def process(self, args):
        help_message =  'minica <command> <options>\n'
        help_message += 'The following commands are allowed:\n'
        for i in self.commands:
            help_message += i.help_msg
        
        sys.stdout.write(help_message)
        return ERR_OK


class VersionCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('version', print_messages)
        self.help_msg = '       version The version command has no options\n'
    
    def process(self, args):
        self.report(PROG_VERSION)
        return ERR_OK


class ProfilesCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('profiles', print_messages)
        self.help_msg = '       profiles The profiles command has no options\n'
    
    def process(self, args):
        for i in profiles.get_all_profiles():
            self.report(i)
        
        return ERR_OK


class NewCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('new', print_messages)
        self.help_msg = '       new --ca <name> --org <orgname> [--rootcert <filename>]\n'

    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("minica new command", "minica new <options>", "Create a new CA with the specified name")
        parser.add_argument("-c", "--ca", required=True, help="Name of the new CA")
        parser.add_argument("-o", "--org", required=True, help="Organisation to use in root certificate")
        parser.add_argument("-r", "--rootcert", required=False, help="File into which a DER version of the root certificate is written (optional)")

        return parser.parse_args(args[1:])

    def __gen_serial(self, root_serial):
        h = hex(root_serial + 1)[2:]
        
        if (len(h) % 2) != 0:
            h = f"0{h}"
        
        return h

    def __make_dir(self, dir_name, org_name):
        os.mkdir(CA_HOME_DIRECTORY / dir_name, 0o700)
        os.mkdir(CA_HOME_DIRECTORY / dir_name / 'private', 0o700)
        os.mkdir(CA_HOME_DIRECTORY / dir_name / 'certs', 0o700)
        os.mkdir(CA_HOME_DIRECTORY / dir_name / 'crls', 0o700)
        os.mkdir(CA_HOME_DIRECTORY / dir_name / 'temp', 0o700)

        (CA_HOME_DIRECTORY / dir_name / 'profile.txt').write_text(PROFILE.name)
        (CA_HOME_DIRECTORY / dir_name / 'private' / 'serial.txt').write_text(self.__gen_serial(ROOT_SERIAL))
        # The CRL number is in hex
        (CA_HOME_DIRECTORY / dir_name / 'crls' / 'crlnumber.txt').write_text('1000')

        with open(CA_HOME_DIRECTORY / dir_name  / 'private' / 'index.txt', "wb") as index_file:
            # simply create file
            pass
        
        ini = INIFile([])
        ca_ext_section = []
        ca_ext_section.append(('subjectKeyIdentifier', 'hash'))
        ca_ext_section.append(('authorityKeyIdentifier','keyid:always'))
        ca_ext_section.append(('basicConstraints', 'critical,CA:true'))
        ca_ext_section.append(('keyUsage', 'critical,cRLSign, keyCertSign'))
        ini.add_section(('ca_extensions', ca_ext_section))
        
        req_section = [('prompt', 'no'), ('distinguished_name', 'ca_dn')]
        if PROFILE.root_hash != None:
            req_section.append(('default_md', PROFILE.root_hash))

        ini.add_section(('req', req_section))
        
        dn_section = [('C', DEFAULT_COUNTRY), ('O', org_name), ('OU', 'CA'),('CN', dir_name)]
        ini.add_section(('ca_dn', dn_section))
        
        ini.write(CA_HOME_DIRECTORY / dir_name / 'private' / 'newca.cnf')
    
    def __make_root(self, dir_name, rootcert_filename):
        exc = CmdExecutor()
        password = self.get_new_secret_func(SEC_TYPE_CA)
        key_gen_params = PROFILE.key_gen_factory(True)
        
        self.report('Generating CA key pair ....')

        ca_key_file = CA_HOME_DIRECTORY / dir_name / 'private' / 'CAkey.pem'
        ca_cert_file = CA_HOME_DIRECTORY / dir_name / 'private' / 'CAcert.pem'
        cfg_file = CA_HOME_DIRECTORY / dir_name / 'private' / 'newca.cnf'

        cmd = key_gen_params.get_gen_command(ca_key_file, password)
        exc.exception_str = 'Unable to generate private CA Key'
        exc.execute_command(cmd)
        
        self.report('Done!')        
        self.report('Creating root certificate ....')
                            
        serial = ROOT_SERIAL
        validity = ROOT_VALID_YEARS * 365
        
        exts = 'ca_extensions'

        cmd = ["openssl", "req", "-new", "-x509", "-out", ca_cert_file, "-key", ca_key_file, "-days", str(validity), "-set_serial", str(serial), "-extensions", exts, "-passin", f"pass:{password}", "-config", cfg_file]
        exc.exception_str = 'Unable to create root certificate'
        exc.execute_command(cmd)
        
        self.report('Done!')

        if (rootcert_filename != None) and (rootcert_filename != ""):
            self.report(f"Copying root certificte in DER format to '{rootcert_filename}'")

            cmd = ["openssl", "x509", "-in", ca_cert_file, "-outform", "DER", "-out", rootcert_filename]
            exc.exception_str = 'Unable to convert root cert to DER'
            exc.execute_command(cmd)

            self.report('Done!')

    def make_new(self, ca, org, rootcert = None):
        ca_dir = CA_HOME_DIRECTORY / ca
        ca_key_file = ca_dir / 'private' / 'CAkey.pem'

        # Make sure we do not overwrite an existing private key
        if ca_key_file.exists():
            raise SSLCAException("CA private key already exists")

        # Check if CA dir exists
        if ca_dir.is_dir():
            raise SSLCAException("CA dir already exists")

        try:
            self.__make_dir(ca, org)
            self.__make_root(ca, rootcert)
        except:
            # The CA did not exist before and something went wrong while creating it
            # => Perform cleanup
            shutil.rmtree(ca_dir)
            raise

    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        self.make_new(params.ca, params.org, params.rootcert)


class FileCleaner:
    def __init__(self, files_to_clean) -> None:
        self.files_to_clean = files_to_clean
    
    def clean(self):
        for i in self.files_to_clean:
            try:
                os.remove(i)
            except:
                pass


class OpenSSLCertIssuer:
    def __init__(self, ca_name, secret_getter, reporter_func):
        self.ca_name = ca_name
        self.write_pem = True
        self.split_pem = False
        self.common_names = []
        self.org_name = ""
        self.extensions_section = ""
        self.include_cdp = False
        self.use_legacy_algorithms = False
        self.secret_getter = secret_getter
        self.__report = reporter_func

    def add_cdp(self, ext_section):
        if not self.include_cdp:
            return
        
        ext_section.append(('crlDistributionPoints', f'URI:{CDP_URL}'))

    def add_common_extensions(self, ext_section):
        ext_section.append(('subjectKeyIdentifier', 'hash'))
        ext_section.append(('authorityKeyIdentifier','keyid:always'))
        ext_section.append(('basicConstraints', 'critical,CA:FALSE'))
        self.add_cdp(ext_section)

    def issue_cert(self, key_file_out, pfx_file, ini_modifier):
        exc = CmdExecutor()
        ca_cfg_file = CA_HOME_DIRECTORY / self.ca_name / 'private' / 'newca.cnf'
        cert_cfg_file = CA_HOME_DIRECTORY / self.ca_name / 'temp' / 'newcert.cnf'
        key_file = CA_HOME_DIRECTORY / self.ca_name / 'temp' / 'server.pem'
        p10_request_file = CA_HOME_DIRECTORY / self.ca_name / 'temp' / 'newcert.p10'
        cert_file = CA_HOME_DIRECTORY / self.ca_name / 'temp' / 'newcert.pem'
        
        cleaner = FileCleaner([cert_cfg_file, key_file, p10_request_file, cert_file])

        key_gen_params = PROFILE.key_gen_factory(False)
        
        try:
            self.org_name = INIFile.read_key(ca_cfg_file, 'ca_dn', 'O')
                        
            ini = INIFile.get_std_sections(self.ca_name)
            ini = ini_modifier(ini, self)
            
            ini.write(cert_cfg_file)

            pass1 = self.secret_getter.get_secret_func(SEC_TYPE_CA)                        
            p12_pass1 = self.secret_getter.get_new_secret_func(SEC_TYPE_P12)
            
            self.__report('Generating key pair ....')

            cmd = key_gen_params.get_gen_command(key_file)
            exc.exception_str = 'Generating private-key failed'
            exc.execute_command(cmd)
            
            self.__report('Done!')        
            self.__report(f"Issuing certificate for '{self.common_names[0]}' ...")

            cmd = ["openssl", "req", "-new", "-out", p10_request_file, "-key", key_file, "-config", cert_cfg_file]
            if PROFILE.ee_hash != None:
                cmd.append(f"-{PROFILE.ee_hash}")
            
            exc.exception_str = 'Creating CSR failed failed'
            exc.execute_command(cmd)
            
            cmd = ["openssl", "ca", "-notext", "-config", cert_cfg_file, "-in", p10_request_file, "-out", cert_file, "-passin", f"pass:{pass1}", "-extensions", self.extensions_section, "-name", "CA_default", "-batch"]
            exc.exception_str = 'Issuing certificate failed'
            exc.execute_command(cmd)
                
            cmd = ["openssl", "pkcs12", "-inkey", key_file, "-in", cert_file, "-export", "-password", f"pass:{p12_pass1}", "-out", pfx_file]

            if self.use_legacy_algorithms:
                cmd.append("-legacy")

            exc.exception_str = 'Creating PFX file failed'
            exc.execute_command(cmd)            
            
            self.__report('Done!')
            
            if self.write_pem:
                if not self.split_pem:
                    pri_key = key_file.read_bytes()                    
                    cert = cert_file.read_bytes()                    
                    pathlib.Path(key_file_out).write_bytes(pri_key + cert)
                else:
                    shutil.copyfile(key_file, f"{key_file_out}_key.pem")
                    shutil.copyfile(cert_file, f"{key_file_out}_crt.pem")
        finally:
            cleaner.clean()


class NewServerCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('srvcrt', print_messages)
        self.help_msg = '       srvcrt --ca <caname> --cn <name> [<name> ...] --pem <pemfile> --pfx <pfxfile> [--cdp] [--split] [--legacy]\n'
    
    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("minica srvcrt command", "minica srvcrt <options>", "Create a new TLS server certificate")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")
        parser.add_argument("--cn", nargs='+', required=True,  help="Host names of the server")
        parser.add_argument("--pem", required=True, help="File into which the PEM version of the certificate is written")
        parser.add_argument("--pfx", required=True, help="File into which the PFX version of the certificate is written")
        parser.add_argument('--cdp', action='store_true', required=False, help="If present include CRL Distribution Point")
        parser.add_argument('--split', action='store_true', required=False, help="If present separate PEM files for cert and key are written")
        parser.add_argument('--legacy', action='store_true', required=False, help="If present use legacy algorithms")

        return parser.parse_args(args[1:])
    
    def __make_config(self, ini, issuer):
        issuer.extensions_section = 'server_extensions'

        key_usages = PROFILE.get_server_key_usages()
        if key_usages is None:
            raise SSLCAException("Server certificates are not supported by the algorithm family")

        server_ext_section = []
        issuer.add_common_extensions(server_ext_section)
        server_ext_section.append(('keyUsage', f'critical,{key_usages}'))
        server_ext_section.append(('extendedKeyUsage', 'serverAuth'))
        server_ext_section.append(('subjectAltName', '@alt_names'))
        ini.add_section((issuer.extensions_section, server_ext_section))            
        
        alt_names_section = []
        count = 0
        for i in issuer.common_names:  
            alt_names_section.append((f"DNS.{count}", i))
            count += 1
        
        ini.add_section(('alt_names', alt_names_section))
        
        req_section = [('prompt', 'no'), ('distinguished_name', 'server_dn')]
        ini.add_section(('req', req_section))
        
        dn_section = [('C', DEFAULT_COUNTRY), ('O', issuer.org_name), ('CN', issuer.common_names[0])]
        ini.add_section(('server_dn', dn_section))

        return ini        

    def make_server_cert(self, ca_name, common_names, key_file_out, pfx_file, cdp, split_pem, legacy = False):
        Command.check_profile(ca_name)
        issuer = OpenSSLCertIssuer(ca_name, self, self.report)
        issuer.common_names = common_names
        issuer.include_cdp = cdp
        issuer.use_legacy_algorithms = legacy
        issuer.split_pem = split_pem
        issuer.issue_cert(key_file_out, pfx_file, self.__make_config)

    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        self.make_server_cert(params.ca, params.cn, params.pem, params.pfx, params.cdp, params.split, params.legacy)


class NewClientCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('clientcrt', print_messages)
        self.help_msg = '       clientcrt --ca <caname> --cn <name> --pfx <pfxfile> [--cdp] [--legacy]\n'

    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("OpenSSL CA clientcrt command", "minica clientcrt <options>", "Create a new certificate for TLS client authentication")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")
        parser.add_argument("--cn", required=True, help="CommonName which is to be used to create the client certificate")
        parser.add_argument("--pfx", required=True, help="File into which the created certificate is written in PFX format")
        parser.add_argument('--cdp', action='store_true', required=False, help="If present include CRL Distribution Point")
        parser.add_argument('--legacy', action='store_true', required=False, help="If present use legacy algorithms")

        return parser.parse_args(args[1:])
    
    def __make_config(self, ini, issuer):
        issuer.extensions_section = 'client_extensions'

        key_usages = PROFILE.get_client_key_usages()
        if key_usages is None:
            raise SSLCAException("Client certificates are not supported by the algorithm family")

        client_ext_section = []
        issuer.add_common_extensions(client_ext_section)
        client_ext_section.append(('keyUsage', f'critical,{key_usages}'))
        client_ext_section.append(('extendedKeyUsage', 'clientAuth'))
        ini.add_section((issuer.extensions_section, client_ext_section))
        
        req_section = [('prompt', 'no'), ('distinguished_name', 'client_dn')]
        ini.add_section(('req', req_section))
        
        dn_section = [('C', DEFAULT_COUNTRY), ('O', issuer.org_name), ('CN', issuer.common_names[0])]
        ini.add_section(('client_dn', dn_section))

        return ini 

    def make_client_cert(self, ca_name, common_name, p12_file_name, cdp, legacy = False):
        Command.check_profile(ca_name)
        issuer = OpenSSLCertIssuer(ca_name, self, self.report)
        issuer.common_names = [common_name]
        issuer.write_pem = False
        issuer.include_cdp = cdp
        issuer.use_legacy_algorithms = legacy
        issuer.issue_cert("", p12_file_name, self.__make_config)

    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        self.make_client_cert(params.ca, params.cn, params.pfx, params.cdp, params.legacy)


class ChangeCAPwCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('pwchange', print_messages)
        self.help_msg = '       pwchange --ca <caname>\n'
    
    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("minica change CA password command", "minica pwchange <options>", "Change password of CA private key")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")

        return parser.parse_args(args[1:])

    def make_pw_change(self, ca_name):
        Command.check_profile(ca_name)
        exc = CmdExecutor()
        ca_pri_key_file = CA_HOME_DIRECTORY / ca_name / 'private' / 'CAkey.pem'
        temp_file = CA_HOME_DIRECTORY / ca_name / 'temp' / 'CAkey_new.pem'

        cleaner = FileCleaner([temp_file])

        try:
            self.report("Enter current password")
            old_password = self.get_secret_func(SEC_TYPE_CA)

            # Check the current password before asking for a new one
            cmd = ["openssl", "pkey", "-in", ca_pri_key_file, "-passin", f"pass:{old_password}", "-noout"]
            exc.exception_str = 'Decrypting CA private key failed'
            exc.execute_command(cmd)

            self.report("Enter new password")
            new_password = self.get_new_secret_func(SEC_TYPE_CA)

            # Re-encrypt in one step so that the plaintext key is never written to disk.
            # pkey works for all key types (RSA, EC, ML-DSA, ...)
            cmd = ["openssl", "pkey", "-in", ca_pri_key_file, "-passin", f"pass:{old_password}", "-aes256", "-passout", f"pass:{new_password}", "-out", temp_file]
            exc.exception_str = 'Encrypting CA private key failed'
            exc.execute_command(cmd)

            # Atomically replace the old key so that a failure can not leave a corrupted key behind
            os.replace(temp_file, ca_pri_key_file)

            self.report("Done!")
        finally:
            cleaner.clean()

    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        self.make_pw_change(params.ca)


class NewMailCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('mailcrt', print_messages)
        self.help_msg = '       mailcrt --ca <caname> --cn <name> --mail <mail address> --type <encauth|enc|auth> --pfx <pfxfile> [--cdp] [--legacy]\n'

    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("OpenSSL CA mailcrt command", "minica mailcrt <options>", "Create a new S/MIME certificate")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")
        parser.add_argument("--cn", required=True, help="CommonName which is to be used to create the certificate")
        parser.add_argument("--pfx", required=True, help="File into which the created certificate is written in PFX format")
        parser.add_argument("--mail", required=True, help="Mail address which is to be used to create the certificate")
        parser.add_argument("--type", choices=['encauth', 'enc', 'auth'], required=True, help="Type of KeyUsage to use in the certificate")
        parser.add_argument('--cdp', action='store_true', required=False, help="If present include CRL Distribution Point")
        parser.add_argument('--legacy', action='store_true', required=False, help="If present use legacy algorithms")

        return parser.parse_args(args[1:])
    
    def __make_config(self, ini, issuer):
        mail_ext_section = []
        issuer.add_common_extensions(mail_ext_section)
        
        if issuer.cert_type == 'encauth':
            key_usages = PROFILE.get_mail_encauth_key_usages()
        elif issuer.cert_type == 'enc':
            key_usages = PROFILE.get_mail_enc_key_usages()
        else:
            key_usages = PROFILE.get_mail_auth_key_usages()

        if key_usages is None:
            raise SSLCAException(f"Mail certificates of type {issuer.cert_type} are not supported by the algorithm family")

        mail_ext_section.append(('keyUsage', f'critical,{key_usages}'))
        mail_ext_section.append(('subjectAltName',f'email:{issuer.mailaddress}'))
        mail_ext_section.append(('extendedKeyUsage', 'emailProtection'))

        issuer.extensions_section = 'mail_extensions'
        ini.add_section((issuer.extensions_section, mail_ext_section))
        
        req_section = [('prompt', 'no'), ('distinguished_name', 'mail_dn')]
        ini.add_section(('req', req_section))
        
        dn_section = [('C', DEFAULT_COUNTRY), ('O', issuer.org_name), ('CN', issuer.common_names[0]), ('OU', issuer.org_unit), ('emailAddress', issuer.mailaddress)]
        ini.add_section(('mail_dn', dn_section))

        return ini

    def make_mail_cert(self, ca_name, common_name, mailaddress, cert_type, p12_file_name, cdp, legacy = False):
        Command.check_profile(ca_name)
        issuer = OpenSSLCertIssuer(ca_name, self, self.report)
        issuer.common_names = [common_name]
        issuer.write_pem = False
        issuer.mailaddress = mailaddress
        issuer.cert_type = cert_type
        issuer.org_unit = DEFAULT_OU
        issuer.include_cdp = cdp
        issuer.use_legacy_algorithms = legacy
        issuer.issue_cert("", p12_file_name, self.__make_config)

    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        self.make_mail_cert(params.ca, params.cn, params.mail, params.type, params.pfx, params.cdp, params.legacy)


class MakeCRLCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('crl', print_messages)
        self.help_msg = '       crl --ca <caname>\n'
    
    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("OpenSSL CA create  CRL command", "minica crl <options>", "Create a new CRL for the CA")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")
        parser.add_argument("-o", "--out", required=False, help="File name of CRL. crl.pem if not specified.")

        return parser.parse_args(args[1:])
    
    def make_crl(self, ca_name, out_file):
        Command.check_profile(ca_name)
        exc = CmdExecutor()
        ca_cfg_file = CA_HOME_DIRECTORY / ca_name / 'temp' / 'ca.cnf'
        
        cleaner = FileCleaner([ca_cfg_file])
        
        try:
            ini = INIFile.get_std_sections(ca_name)                        
            ini.write(ca_cfg_file)            
            pass1 = self.get_secret_func(SEC_TYPE_CA)
                        
            self.report('Generating CRL ....')

            cmd = ["openssl", "ca", "-config", ca_cfg_file, "-passin", f"pass:{pass1}", "-name", "CA_default", "-gencrl", "-out", out_file]
            exc.exception_str = 'Generating CRL failed'
            exc.execute_command(cmd)
            
            self.report('Done!')                        
        finally:
            cleaner.clean()
    
    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        out_file_name = 'crl.pem'

        if (params.out != "") and (params.out != None):
            out_file_name = params.out

        self.make_crl(params.ca, out_file_name)


class MakeRevokeCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('revoke', print_messages)
        self.help_msg = '       revoke --ca <caname> --serial <serial number of cert to revoke>\n'

    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("OpenSSL CA revoke command", "minica revoke <options>", "Revoke a certificate with a given serial number. The serial number can be determined through the list command.")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")
        parser.add_argument("--serial", required=True, help="Serial number of certificate to revoke")

        return parser.parse_args(args[1:])
    
    def make_revoke(self, ca_name, certfile):
        Command.check_profile(ca_name)
        exc = CmdExecutor()
        ca_config_file = CA_HOME_DIRECTORY / ca_name / 'temp' / 'ca.cnf'
        created_files = [ca_config_file]
        
        cleaner = FileCleaner(created_files)

        try:
            ini = INIFile.get_std_sections(ca_name)   
            ini.write(ca_config_file)            
            pass1 = self.get_secret_func(SEC_TYPE_CA)
                        
            self.report('Revoking cert ....')
            cert_file_to_revoke = CA_HOME_DIRECTORY / ca_name / 'certs' / f"{certfile}.pem"

            cmd = ["openssl", "ca", "-config", ca_config_file, "-name", "CA_default", "-passin", f"pass:{pass1}", "-revoke", cert_file_to_revoke]
            exc.exception_str = f'Revocation of cert "{cert_file_to_revoke}" failed'
            exc.execute_command(cmd)
            
            self.report('Done!')   
        finally:
            cleaner.clean()
    
    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        self.make_revoke(params.ca, params.serial)


class ShowCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('show', print_messages)
        self.help_msg = '       show --ca <caname> --serial <serial number of cert to show>\n'

    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("OpenSSL CA show command", "minica show <options>", "Show/parse certificate with given serial number. The serial number can be determined through the list command.")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")
        parser.add_argument("--serial", required=True, help="Serial number of certificate to show")

        return parser.parse_args(args[1:])

    def make_show(self, ca_name, certfile):
        Command.check_profile(ca_name)
        exc = CmdExecutor(True)
        cert_file_to_show = CA_HOME_DIRECTORY / ca_name / 'certs' / f"{certfile}.pem"

        cmd = ["openssl", "x509", "-in", cert_file_to_show, "-text"]
        exc.exception_str = f'Parsing cert "{cert_file_to_show}" failed'
        exc.execute_command(cmd)

    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        self.make_show(params.ca, params.serial)


class ListCommand(Command):
    def __init__(self, print_messages = SHOW_PROG_OUTPUT):
        super().__init__('list', print_messages)
        self.help_msg = '       list --ca <caname>\n'

    def __parse_args_alt(self, args):
        parser = argparse.ArgumentParser("OpenSSL CA list certificates command", "minica list <options>", "List certificate database of CA")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")

        return parser.parse_args(args[1:])

    def make_list(self, ca_name):
        Command.check_profile(ca_name)
        ca_index_file = CA_HOME_DIRECTORY / ca_name / 'private' / 'index.txt'
        
        with open(ca_index_file, "r") as f:
            lines = f.readlines()
        
        for i in lines:
            sys.stdout.write(i)

    def proc_int(self, args):
        params = self.__parse_args_alt(args)
        self.make_list(params.ca)


class ExpiryCommand(Command):
    def __init__(self):
        super().__init__('expiry', False)
        self.help_msg = '       expiry --ca <caname>\n'

    def proc_int(self, args):
        parser = argparse.ArgumentParser("OpenSSL CA list expiry dates", "minica expiry <options>", "List expiry dates of non expired certificates")
        parser.add_argument("-c", "--ca", required=True, help="Name of the CA")
        params = parser.parse_args(args[1:])
        Command.check_profile(params.ca)
        certs_dir = CA_HOME_DIRECTORY / params.ca / 'certs'

        if not certs_dir.is_dir():
            print(f"Not a directory: {certs_dir}")
            return

        now = datetime.now(timezone.utc)
        use_color = sys.stdout.isatty()

        for path in ExpiryCommand.iter_pem_files(certs_dir):
            try:
                cert = ExpiryCommand.load_certificate(path)
            except ValueError as exc:
                print(f"{path.name}: failed to parse ({exc})")
                continue

            expiry = cert.not_valid_after_utc
            if expiry <= now:
                continue

            cn_txt = ExpiryCommand.common_name(cert)
            serial_nr_txt = path.name[:len(path.name) - 4]
            expiry_text = expiry.ctime()
            line = ExpiryCommand.format_line(serial_nr_txt, cn_txt, expiry_text, use_color, (expiry - now) <= EXPIRY_WARNING)

            print(line)

    @staticmethod
    def format_line(serial_number, common_name, expiry_date, use_color, is_expired):
        prefix = f"{serial_number}: {common_name}"
        if is_expired:
            if use_color:
                expiry_date = f"{HIGHLIGHT_START}{expiry_date}{HIGHLIGHT_END}"

            expiry_date = f"{expiry_date} *"

        return f"{prefix}  -->  {expiry_date}"

    @staticmethod
    def load_certificate(path):
        data = path.read_bytes()
        return x509.load_pem_x509_certificate(data)

    @staticmethod
    def common_name(cert):
        attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not attributes:
            return "<no CN>"
        return attributes[0].value

    @staticmethod
    def iter_pem_files(path):
        yield from sorted(path.glob("*.pem"))


def init():
    set_ca_dir(CA_BASE_DIR)
    alt_dir = os.environ.get(CA_ENV)

    if alt_dir != None:
        set_ca_dir(alt_dir)

    profile_name = os.environ.get(CA_PROFILE)
    if profile_name is not None:
        set_profile(profile_name)
    
    cdp_url = os.environ.get(CA_CDP_ENV)
    if cdp_url is not None:
        set_cdp_url(cdp_url)


def set_profile(profile_name):
    global PROFILE
    p = profiles.get_registered_profile(profile_name)

    if p is not None:
        PROFILE = p
    else:
        raise SSLCAException(f'Unknown profile "{profile_name}" requested')


def set_ca_dir(new_dir):
    global CA_HOME_DIRECTORY
    CA_HOME_DIRECTORY = pathlib.Path(new_dir)


def set_cdp_url(cdp_url):
    global CDP_URL
    if cdp_url == "":
        raise SSLCAException("Empty CDP URL detected")

    parsed = urlparse(cdp_url)
    if parsed.scheme not in ("http", "ldap") or not parsed.netloc:
        raise SSLCAException(f"Invalid CDP URL: {cdp_url}")
    if "," in cdp_url:
        raise SSLCAException("CDP URL must not contain a comma")
    CDP_URL = cdp_url


def run_cli(argv):
    exit_code = 0
    help = HelpCommand()
    
    commands = [NewCommand(), NewClientCommand(), NewServerCommand(), NewMailCommand(), MakeCRLCommand(), MakeRevokeCommand(), ListCommand(), ShowCommand(), ChangeCAPwCommand(), VersionCommand(), ExpiryCommand(), ProfilesCommand()]
    # help has to be the last command in the list
    commands.append(help)
    help.set_commands(commands)
    
    if len(argv) == 1:
        exit_code = help.process(argv)
    else:
        command_line = argv[1:]
        for i in commands:
            if i.recognize(command_line) == True:
                exit_code = i.process(command_line)
                break
    
    sys.exit(exit_code)

if __name__ == '__main__':
    try:
        init()
    except Exception as e:
        Command.print_exception(e)
        sys.exit(42)

    REPO.current = "auto"
    run_cli(sys.argv)
else:
    init()

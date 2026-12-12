# minica

A Python script that allows you to run a mini CA based on OpenSSL. This in turn has the consequence
that OpenSSL has to be installed  on your system, and it has to be in the path of the user who is calling `minica`.
One can use `minica` as a command line program or directly in Python code after a corresponding `import minica`. 
It is intended for issuing certificates in a home or lab setting and is not suitable for large deployments.
Consequently in order to keep things simple the root cert is used to issue end entity certificates without 
an intermediate CA. If desired a CA can, however, be made to appear as an intermediate CA under another `minica` CA via 
cross-certification (see below). At the moment `minica` supports RSA, ECDSA, ML-DSA and SLH-DSA. Using the ML-DSA or
SLH-DSA profiles allows you to experiment with Post Quantum Cryptography. You will need openssl 3.5 or newer for that to
work. It also has to be noted that ML-DSA works on Windows whereas SLH-DSH does not.

# The command line interface

`minica` implements several commands which in turn require certain options. Here a summary of all the commands and
their options:

```
minica <command> <options>
The following commands are allowed:
       new --ca <name> --org <orgname> [--rootcert <filename>] [--profile <profile name>]
       clientcrt --ca <caname> --cn <name> --pfx <pfxfile> [--cdp] [--legacy]
       srvcrt --ca <caname> --cn <name> [<name> ...] --pem <pemfile> --pfx <pfxfile> [--cdp] [--split] [--legacy]
       mailcrt --ca <caname> --cn <name> --mail <mail address> --type <encauth|enc|auth> --pfx <pfxfile> [--cdp] [--legacy]
       crl --ca <caname> --out <crl file>
       revoke --ca <caname> --serial <serial number of cert to revoke>
       list --ca <caname>
       show --ca <caname> --serial <serial number of cert to show>
       pwchange --ca <caname>
       version The version command has no options
       expiry --ca <caname>
       profiles The profiles command has no options
       crosscert --ca <signing caname> --ica <caname to cross-certify> -o <cross cert file> [--days <days>] [--cdp]
       help The help command has no options
```

Before a CA can be used to issue certificates it has to be created via the `new` command. This command creates a 
new subdirectory in  the CA base directory. See below how to determine the base directory. This directory can
contain subdirectories for serveral CAs. The name of the CA subdirectory is derived from the value used with
the `--ca` option. When the option `--rootcert` is present a DER encoded version of the newly created root certificate 
is copied to the specified file. It can then be used to configure the trust settings of browsers or other software.

The three commands `srvcrt`, `mailcrt` and `clientcrt` can be used to issue TLS server, S/MIME oder TLS client certificates.
A server certificate can contain several SANs as specified by the `--cn` option. If the `--cdp` option is present a
`CRLDistributionPoint` Extension is included in the certificate which points browsers or other software to a HTTP URL 
where a Certificate Revocation List of the CA can be found (see below on how to set this URL and how to create a CRL).
If the `--legacy` option is present legacy algorithms (Triple-DES and RC2-40) are used for encryption of private keys
and certificates in the generated PFX file.

When a server certificate is created the certificate and its corresponding private key will not only be
returned in PKCS#12 or PFX format but also in PEM format. When the option `--split` is present, then separate
PEM files are created for the certificate and the key. The names of both files are derived from the value of the `--pem`
option. If `--split` is not given private key and certificate are appended to each other and stored in the same file.

Certificates which are intended for S/MIME can be issued via the `mailcrt` command. The `--type` option can be used to define
whether the new certificate can be utilized to only sign (type `auth`) or encrypt mails (type `enc` ) or for both
purposes (type `encauth`). `enc` and  `encauth` S/MIME certificates can not be created when using the ML-DSA profile.

The `crl` command offers the possibility to create a new CRL for the CA. A CRL lists all the certificates which have been
revoked via the `revoke` command. During a revocation the certificate serial number of the certificate which is to be
invalidated has to be specified via the `--serial` option. This serial number has to be identical to the serial number 
of the certificate as printed by the `list` command. An example

```
V	251004154646Z		02	unknown	/C=DE/O=Daheim/CN=xxxxxxxxxx
V	251004154646Z		03	unknown	/C=DE/O=Daheim/CN=xxxxxxxxxx
V	251004154647Z		04	unknown	/C=DE/O=Daheim/CN=xxxxxxxxxx
```

The serial numbers used in a revocation would be `02`, `03` or `04`. Finally the `show` command offers the possibility 
to look at a parsed version of the certificate specified by its serial number, where the serial number is determined in 
the same way as illustrated above.

Finally there is the `expiry` command which lists all non expired certificates issued by the CA specified through the option
`-c/--ca`. The output lists the serial number, the common name and the expiry date. Certificates which are approaching their
validity end date are followed by a `*` character. If the output is sent to a TTY (instead of a file via `>`) the validity end
date of such certificates is also coloured in red.

# Cross-certification

In the textbook PKI setup there is one root CA and several issuing CAs derived from this root. The task of the issuing CAs 
is to create end entity certificates and the only purpose of the root CA is to issue the intermediate CA certificates of the
issuing CAs. As stated above this is a bit overblown for a lab or home setting, if one is primarily interested in creating
a small number of end entity certificates. On the other hand even in such scenarios the need to have a classical setup may
arise for testing purposes.

`minica` has always offered the functionality to operate more than one CA in parallel to one another and the `crosscert` command
lets you organize two or more of these CAs in such a way that in path validation one CA appears as a subordinate CA to another.
Or in other words a root CA can create an intermediate certificate for another (preexisting) CA. The only non standard element
of this setup is that the root CA is still able to issue end entity certificates. If you refrain from doing so you in essence
have a textbook setup with a root CA and an issuing CA.

It is interesting to note that the typical description of a certificate *hierarchy* where the intermediate is *subordinate*
to the root CA has no tangible technical footprint. The classical view that the root CA controls the intermediate CA happens purely
on an organizational level. From the vantage point of `minica` there is one CA (the root) which, by issuing a cross certificate,
declares that it trusts all certificates issued by another CA (the intermediate) while the intermediate is not affected by that
in any way. One could call this a PGP-style X.509 web of trust.

Technically, a cross certificate is created by the `crosscert` command. The command

```
python3 minica.py crosscert --ca "CA 2" --ica "CA 1" -o ica1.pem
```

lets `CA 2` issue a cross-certificate (here called ICA1) for the public key and the subject of `CA 1`. ICA1 is written in PEM format
to the file given by `-o`. Afterwards every certificate issued by `CA 1`, including those issued before the cross-certificate was created,
can be validated along two chains:

```
end entity cert -> CA 1 root (self-signed)
end entity cert -> ICA1 -> CA 2 root (self-signed)
```

Nothing has to be reissued. The root certificate of `CA 1` is used as the certificate request and the private key of `CA 1` is not needed.
The profiles of both CAs may differ. ICA1 is signed with the algorithm of `CA 2`.

The validity of ICA1 is `ROOT_VALID_YEARS` years unless a number of days is specified via `--days`. It never extends beyond
the expiry date of the root certificate of `CA 2`: a longer validity is cut off at that date. When `--cdp` is present ICA1 contains
a `CRLDistributionPoint` extension which points to the CDP URL (see below), which should then be the location of the CRL of `CA 2`.
You will find an example for creating a three level "hierarchy" in the file `sample_ica.py`.

If you set up a TLS server using a cross certificate you should send the cross certificate in the TLS handshake but you
must not include the intermediate's original root certificate (which was generated when the CA was created using the `new` command).

# Example: Generating a CA, a server and a client certificate

Let's say we want to create a new CA with the common name `Private TLS CA` and the organisation name `At home` in the
directory into which `minica` was cloned. As a first step we would issue the following command:

```
python3 minica.py new --ca "Private TLS CA" --org "At home" --rootcert private_root.crt
```

which creates the CA subdirectory `Private TLS CA` in the `CADATA` folder, generates a key pair and stores the
newly created root certificate in DER format in the file `private_root.crt`. The certificate is valid for five years.
Let's further assume we want to create a TLS server certificate for the machine `testerver.athome.com` which is also known as 
`testserver`. For that we would use the command

```
python3 minica.py srvcrt --ca "Private TLS CA" --cn testserver.athome.com testserver --pem testserver --split --pfx testserver.pfx
```

This creates a new key pair as well as the files `testserver_key.pem`, `testserver_crt.pem` and `testserver.pfx`. The 
PEM  files or alternatively the PFX file can be used to configure your webserver. The new server certificate has a validity period of 
one year and two SANs. Finally we could create a TLS client certificate for mTLS. This can be achieved via the command

```
python3 minica.py clientcrt --ca "Private TLS CA" --cn Testuser --pfx testuser.pfx
```

The client certificate can then be found in the file `testuser.pfx` and is also valid for one year. If you want to customize the 
defaults for key lengths, validity periods or other behaviour see below.

# Customizing the behaviour of `minica`

The following defaults are defined in the script. Please change them to suit your needs:

```py
# Change here to suit your needs
###############################################
#
# certificate and CRL contents
#
END_ENTITY_VALID_DAYS = 365
ROOT_VALID_YEARS = 5
ROOT_SERIAL = 1
CRL_VALID_DAYS = 30
# Used for all certificates
DEFAULT_COUNTRY = 'DE'
# Only used in S/MIME certificates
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
# Name of optional environment variable which can be used to set the CDP_URL
CA_CDP_ENV = 'MINICA_CDP'
SHOW_OPENSSL_OUTPUT = False
SHOW_PROG_OUTPUT = True
# Length of PKCS#12 password generated by minica in bytes. The password is generated from
# this by a base64 encoding of the bytes
PKCS12_PW_BYTES = 12
###############################################
```

Additionally the following environment variables can be set in order to influence the behaviour of `minica`.

|Name|Contents|
|-|-|
|`MINICA_VERB`| If the variable is set to a value then the full stack trace of exceptions is propagated and printed to the command line, which can be useful to diagnose problems |
|`MINICA_DIR`| The variable  can be used to override the value of `CA_BASE_DIR` during runtime |
|`MINICA_CDP`| Set the CDP URL to use for end entity certificates if `--cdp` is used |

# Profiles

The differences between the supported algorithm suites are embodied by so called profiles. All currently available profiles can be found in the file
`profiles.py`. The list of supported profiles can also be retrieved via the `profiles` command. It is easy to register new profiles with differing
key sizes, curves or parameters for the three algorithm families which are supported "out of the box", i.e. RSA, ECDSA and ML-DSA. Look at the
`register_profile()` calls in `profiles.py` in order understand how this can be achieved.

For a new algorithm family a new profile has to be derived from the `Profile` class. You will then have to at least override the `key_gen_factory()` methods
and you have to check what options to feed into `GenPKeyParams`.

Due to the nature of the algorithms on which all ML-DSA profiles are based no en-/decryption operations can be performed using the
corresponding keys. This in turn means that no S/MIME certificates can be issued with a key usage which would allow en-/decryption when using this profile.

# Using `minica` in Python code

When you want to use `minica.py` in other Python scripts you can import it via `import minica`. For each of the commands mentioned
above you will find a corresponding class in the code, which can be instantiated and then called accordingly. 

## Suppressing textual output

In the constructor of each command class you can define whether calling the `make_....`  method of the class prints anything to the console
or not. A boolean value of `False` suppresses all output. When simply automating certain tasks this output may be useful but it is a potential
distraction in more complicated code. The default for this value can be found in the global variable `SHOW_PROG_OUTPUT`. The global variable
`SHOW_OPENSSL_OUTPUT` is intended to allow the output generated by OpenSSL to be viewed by the user or not. The default is set to not 
show the messages generated by OpenSSL.

## Manually setting the CA base directory

The function `minica.set_ca_dir()` can be used to override the previously set value for the CA base directory. Calling this function
also overrides a value deduced from a potentially set `MINICA_DIR` environment variable.

## Manually setting the CDP URL

The function `minica.set_cdp_url()` can be used to override the currently used value for the CDP URL in end entity certificates.
Calling this function also overrides a value deduced from a potentially set `MINICA_CDP` environment variable.

## Automating password entry

Passwords are used by `minica` to encrypt the private keys of the CA and of newly generated end entitiy certificates. The default
behaviour is to the let the user type in new or previously set passwords for the CA private key and to generate the PFX passwords
for end entity certficates automatically and randomly. This can be a problem when automating certificate issuance
during tests or similar tasks. It is therefore easy to change this behavior. The global variable `minica.REPO` contains a repository which
manages a set of alternative functions for secret retrieval. There are functions to retrieve existing passwords and new passwords.
Additionally there are two types of passwords `minica.SEC_TYPE_CA` and `minica.SEC_TYPE_P12`. The first type is intended 
for encryption of the private key of the CA and the second one signifies that a password is to be used for encryption of end entity private
keys.

Through the function call `minica.REPO.use_new_getters("id", existing_secret_function, new_secret_function)` a new set of secret retrieval
functions can be activated. The first parameter can be set to any value which makes sense in your scenario. The second parameter has to contain
a function which is called when a previosly set password is needed again. The third parameter has to specifiy a function which generates
a new password. Setting the property  `minica.REPO.current` lets you change between different sets of secret retrieval functions as
specified by their ids. The default value of `minica.REPO.current` is `auto`.

Here an example which shows how to make use of alternative secret retrieval functions. In this example (see `new_secret()`) the user has to 
type in a new CA password while generating the root certificate. The passwords for new end entity certificates are generated automatically. 
After inital manual entry of the CA password it is subsequently returned without manual intervention (see `existing_secret()`):

```py
def new_secret(type):
    global CA_PW

    if type == minica.SEC_TYPE_CA:
        CA_PW = minica.SecretGetterRepo.type_new_secret(type)
        return CA_PW
    else:
        raw = secrets.token_bytes(minica.PKCS12_PW_BYTES)
        pw_b = base64.b64encode(raw, b"!$")
        pw = pw_b.decode('ascii').rstrip("=")
        print(f"PFX password: {pw}")
        return pw


def existing_secret(type):
    return CA_PW


minica.REPO.use_new_getters("auto-ca-cache", existing_secret, new_secret)
```

The `existing_secret()` function does not distinguish between `SEC_TYPE_CA` and `SEC_TYPE_P12` passwords as `minica` never needs to call the 
secret retrieval function for existing PKCS#12 passwords when issuing a certificate. Have a look at `sample.py` for a script which generates
a new CA, issues three TLS certificates using this CA, revokes one of the certs and creates a CRL.

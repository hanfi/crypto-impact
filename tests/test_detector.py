from __future__ import annotations

from pathlib import Path

import pytest

from crypto_impact import cbom
from crypto_impact.advisory import builtin_scenarios
from crypto_impact.detector import (
    Catalog,
    CatalogError,
    default_catalog,
    detect,
    is_test_path,
    to_cbom,
)
from crypto_impact.impact import Status, evaluate


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _found(root: Path, **kwargs) -> list[tuple[str, int, str, tuple[str, ...]]]:
    result = detect(root, **kwargs)
    return sorted((d.path, d.line, d.name, d.unresolved) for d in result.detections)


# --------------------------------------------------------------------------- Python


def test_python_imports_literals_and_constants(tmp_path):
    _write(
        tmp_path,
        {
            "app/keys.py": (
                "from cryptography.hazmat.primitives.asymmetric import rsa, ec as curves\n"
                "import cryptography.hazmat.primitives.hashes as h\n"
                "BITS = 3072\n"
                "def make(size):\n"
                "    a = rsa.generate_private_key(65537, 2048)\n"
                "    b = rsa.generate_private_key(public_exponent=65537, key_size=BITS)\n"
                "    c = rsa.generate_private_key(public_exponent=65537, key_size=size)\n"
                "    d = curves.generate_private_key(curves.SECP384R1())\n"
                "    return h.SHA256()\n"
            )
        },
    )
    assert _found(tmp_path) == [
        ("app/keys.py", 5, "RSA-2048", ()),
        ("app/keys.py", 6, "RSA-3072", ()),
        ("app/keys.py", 7, "RSA", ("key size",)),  # parameter: reported, size unknown
        ("app/keys.py", 8, "EC secp384r1", ()),  # the curve call is not reported alone
        ("app/keys.py", 9, "SHA-256", ()),
    ]


def test_python_stdlib_references_and_from_arg(tmp_path):
    _write(
        tmp_path,
        {
            "sig.py": (
                "import hashlib, hmac\n"
                "from hashlib import sha1 as legacy\n"
                "def mac(k, m, name):\n"
                "    hmac.new(k, m, digestmod=hashlib.sha256)\n"
                "    legacy(m)\n"
                "    hashlib.new('md5')\n"
                "    hashlib.new(name)\n"
            )
        },
    )
    assert _found(tmp_path) == [
        ("sig.py", 4, "HMAC", ()),
        ("sig.py", 4, "SHA-256", ()),  # passed as a reference, not called
        ("sig.py", 5, "SHA-1", ()),
        ("sig.py", 6, "md5", ()),
        ("sig.py", 7, "hashlib.new (algorithm not resolved)", ("algorithm",)),
    ]


def test_python_unrelated_names_are_ignored(tmp_path):
    _write(
        tmp_path,
        {
            "x.py": (
                "import myhash\n"
                "class rsa:\n"
                "    def generate_private_key(self): ...\n"
                "rsa().generate_private_key()\n"
                "myhash.sha256()\n"
                "from . import hashlib\n"
                "hashlib.md5()\n"
            )
        },
    )
    assert _found(tmp_path) == []


def test_python_import_aliases_follow_lexical_scopes(tmp_path):
    _write(tmp_path, {"aliases.py": (
        "import hashlib as h\n"
        "def parameter(h):\n"
        "    h.sha1()\n"  # unrelated parameter
        "def local():\n"
        "    import unrelated as h\n"
        "    h.sha1()\n"
        "def closure():\n"
        "    import hashlib as nested\n"
        "    def inner(): return nested.sha1()\n"
        "    return inner\n"
        "[h.sha1() for h in things]\n"
        "h.sha1()\n"
        "class C:\n"
        "    import unrelated as h\n"
        "    h.sha1()\n"
        "    def method(self): return h.sha1()\n"  # class bindings are not visible here
        "def g(getattr):\n"
        "    return getattr(h, 'sha1')\n"
        "from hashlib import sha1 as digest\n"
        "def ref(digest):\n"
        "    return digest\n"
        "ref(digest)\n"
    )})  # fmt: skip
    assert _found(tmp_path) == [
        ("aliases.py", 9, "SHA-1", ()),
        ("aliases.py", 12, "SHA-1", ()),
        ("aliases.py", 16, "SHA-1", ()),
        ("aliases.py", 22, "SHA-1", ()),
    ]


def test_python_parse_error_is_counted(tmp_path):
    _write(tmp_path, {"old.py": "print 'python 2'\n", "ok.py": "import hashlib\nhashlib.md5()\n"})
    result = detect(tmp_path)
    assert [d.path for d in result.detections] == ["ok.py"]
    assert result.coverage() == ["1 Python file(s) could not be parsed"]


# --------------------------------------------------------------------------- Go


GO = """package pki

import (
\t"crypto"
\t"crypto/ecdsa"
\t"crypto/elliptic"
\tr "crypto/rsa"
\t"crypto/sha256"
\t"crypto/x509"
\tjwt "github.com/golang-jwt/jwt/v5"
)

const keyBits = 4096

func f(bits int) {
\tecdsa.GenerateKey(elliptic.P256(), nil)
\tr.GenerateKey(nil, keyBits)
\tr.GenerateKey(nil, bits)
\tr.SignPSS(nil, nil, crypto.SHA256, nil, nil)
\t_ = sha256.Sum256(nil)
\t_ = elliptic.P384()
\t_ = x509.Certificate{SignatureAlgorithm: x509.ECDSAWithSHA384}
\tjwt.New(nil)
}
"""


def test_go(tmp_path):
    _write(tmp_path, {"pki/keys.go": GO, "pki/keys_test.go": GO})
    assert _found(tmp_path) == [
        ("pki/keys.go", 16, "ECDSA P-256", ()),
        ("pki/keys.go", 17, "RSA-4096", ()),
        ("pki/keys.go", 18, "RSA", ("key size",)),
        ("pki/keys.go", 19, "RSASSA-PSS", ()),
        ("pki/keys.go", 19, "SHA-256", ()),
        ("pki/keys.go", 20, "SHA-256", ()),
        ("pki/keys.go", 21, "EC P-384", ()),  # a curve on its own is reported
        ("pki/keys.go", 22, "ECDSA-SHA384", ()),
    ]
    assert detect(tmp_path).tests_skipped == 1
    assert len(_found(tmp_path, include_tests=True)) == 16


# --------------------------------------------------------------------------- Java


JAVA = """package demo;

import java.security.Signature;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import java.security.spec.ECGenParameterSpec;

class Crypto {
    private static final String ALG = "SHA256withECDSA";

    void f(String configured, byte[] k) throws Exception {
        Signature.getInstance(ALG);
        Cipher.getInstance("AES/GCM/NoPadding");
        java.security.MessageDigest.getInstance("SHA-1");
        new SecretKeySpec(k, "HmacSHA256");
        new ECGenParameterSpec("secp256r1");
        Mac.getInstance(configured);
        Other.getInstance("RSA");
    }
}
"""


def test_java(tmp_path):
    _write(tmp_path, {"src/main/java/demo/Crypto.java": JAVA})
    path = "src/main/java/demo/Crypto.java"
    assert _found(tmp_path) == [
        (path, 12, "SHA256withECDSA", ()),  # same-file constant
        (path, 13, "AES/GCM/NoPadding", ()),  # wildcard import
        (path, 14, "SHA-1", ()),  # fully-qualified
        (path, 15, "HmacSHA256", ()),
        (path, 16, "EC secp256r1", ()),
        (path, 17, "JCE Mac (algorithm not resolved)", ("algorithm",)),
    ]


# --------------------------------------------------------------------------- files, CBOM


def test_files_walk_and_coverage(tmp_path):
    _write(
        tmp_path,
        {
            "web/app.ts": "",
            "web/lib.js": "",
            "node_modules/dep/x.py": "import hashlib\nhashlib.md5()\n",
            ".hidden/y.py": "import hashlib\nhashlib.md5()\n",
            "tests/test_z.py": "import hashlib\nhashlib.md5()\n",
            "README.md": "",
        },
    )
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    _write(outside, {"secret.py": "import hashlib\nhashlib.md5()\n"})
    (tmp_path / "link").symlink_to(outside, target_is_directory=True)
    (tmp_path / "linked.py").symlink_to(outside / "secret.py")
    result = detect(tmp_path)
    assert result.detections == []
    assert result.coverage() == [
        "1 JavaScript file(s): no crypto detector for this language yet",
        "1 TypeScript file(s): no crypto detector for this language yet",
        "1 test file(s) skipped",
    ]


@pytest.mark.parametrize(
    ("path", "is_test"),
    [
        ("tests/x.py", True),
        ("pkg/test_x.py", True),
        ("pkg/x_test.go", True),
        ("src/test/java/A.java", True),
        ("src/main/java/ATest.java", True),
        ("src/main/java/Attest.java", False),
        ("pkg/latest.py", False),
        ("contest/x.go", False),
    ],
)
def test_is_test_path(path, is_test):
    assert is_test_path(path) is is_test


def test_cbom_is_valid_grouped_and_classified(tmp_path):
    _write(
        tmp_path,
        {
            "a.py": "import hashlib\nhashlib.sha1()\nhashlib.sha1()\n",
            "b.go": 'package b\nimport "crypto/rsa"\nfunc f() { rsa.GenerateKey(nil, 2048) }\n',
        },
    )
    doc = to_cbom(detect(tmp_path), name="demo")
    assert cbom.validate(doc) == []
    by_name = {c["name"]: c for c in doc["components"]}
    assert [o["line"] for o in by_name["SHA-1"]["evidence"]["occurrences"]] == [2, 3]
    rsa = by_name["RSA-2048"]
    assert rsa["cryptoProperties"]["algorithmProperties"] == {"parameterSetIdentifier": "2048"}
    assert rsa["properties"] == [{"name": "crypto-impact:algorithm", "value": "RSA"}]

    assets = {a.name: a for a in cbom.extract(doc).assets}
    assert assets["RSA-2048"].classification.confidence == "confirmed"
    assert assets["RSA-2048"].key_size == 2048
    pk = next(a for a in builtin_scenarios() if a.id == "SCN-CLASSICAL-PK-BREAK")
    sha1 = next(a for a in builtin_scenarios() if a.id == "SCN-SHA1-DEPRECATED")
    assert [r.status for r in evaluate(pk, [assets["RSA-2048"]])] == [Status.AFFECTED]
    assert [r.status for r in evaluate(sha1, [assets["SHA-1"]])] == [Status.AFFECTED]


# --------------------------------------------------------------------------- catalog


def test_default_catalog_loads():
    catalog = default_catalog()
    assert catalog.lookup("go", "crypto/sha512.Sum512_256") is not None  # wildcard rule
    assert catalog.lookup("go", "crypto/sha512.sub.X") is None
    assert catalog.has_class("java", "javax.crypto.Cipher")
    assert catalog.has_class("java", "javax.crypto.spec.SecretKeySpec")


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ({"call": "x.y", "algorithm": "NOPE"}, "unknown algorithm 'NOPE'"),
        ({"call": "x.y"}, "needs algorithm, from_arg, curve_name or label"),
        ({"call": "x.y", "algorithm": "RSA", "curve_name": "P-256"}, "exclusive"),
        ({"call": "x.y", "from_arg": {"index": 0}}, "from_arg needs a label"),
        ({"call": "x.y", "algorithm": "RSA", "key_size": 1}, "key_size is"),
        ({"call": "x.y", "algorithm": "RSA", "colour": "red"}, "unknown field(s) ['colour']"),
    ],
)
def test_catalog_validation(rule, message):
    with pytest.raises(
        CatalogError, match=message.replace("(", r"\(").replace(")", r"\)").replace("[", r"\[")
    ):
        Catalog.from_data({"python": [rule]})


def test_cli_detect_then_impact(tmp_path):
    from typer.testing import CliRunner

    from crypto_impact.cli import app

    src = _write(
        tmp_path / "svc",
        {"k.go": 'package k\nimport "crypto/ecdsa"\nfunc f() { ecdsa.Sign(nil, nil, nil) }\n'},
    )
    out = tmp_path / "cbom.json"
    runner = CliRunner()
    done = runner.invoke(app, ["detect", str(src), "-o", str(out)])
    assert done.exit_code == 0, done.output
    assert "1 asset(s), 1 occurrence(s), files read: 1 go" in done.output
    done = runner.invoke(app, ["impact", "SCN-ECDLP-BREAK", str(out), "-f", "json"])
    assert done.exit_code == 0, done.output
    assert '"path": "k.go"' in done.output


def test_python_scopes_class_constants_and_defaults(tmp_path):
    _write(
        tmp_path,
        {
            "k.py": (
                "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                "SIZE = 1024\n"
                "class Keys:\n"
                "    KEY_SIZE = 4096\n"
                "    def make(self):\n"
                "        return rsa.generate_private_key(65537, self.KEY_SIZE)\n"
                "def local():\n"
                "    size = 3072\n"
                "    return rsa.generate_private_key(65537, size)\n"
                "def shadow(SIZE):\n"
                "    return rsa.generate_private_key(65537, SIZE)\n"  # the parameter, not 1024
                "def default(key_size=2048):\n"
                "    return rsa.generate_private_key(65537, key_size)\n"
                "def reassigned():\n"
                "    n = 2048\n"
                "    n = 4096\n"
                "    return rsa.generate_private_key(65537, n)\n"
                "def module_level():\n"
                "    return rsa.generate_private_key(65537, SIZE)\n"
            )
        },
    )
    assert _found(tmp_path) == [
        ("k.py", 6, "RSA-4096", ()),
        ("k.py", 9, "RSA-3072", ()),
        ("k.py", 11, "RSA", ("key size",)),
        ("k.py", 13, "RSA (key size set at run time, default 2048)", ("key size",)),
        ("k.py", 17, "RSA", ("key size",)),
        ("k.py", 19, "RSA-1024", ()),
    ]


def test_python_jose_lists_aliases_and_key_types(tmp_path):
    _write(
        tmp_path,
        {
            "a.py": (
                "import jwt\n"
                "from Cryptodome.PublicKey import RSA\n"
                "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                "from passlib.context import CryptContext\n"
                "import nacl.signing\n"
                "jwt.encode(claims, key, algorithm='ES256')\n"
                "jwt.decode(token, key, algorithms=['RS256', 'HS256'])\n"
                "RSA.generate(2048)\n"
                "def check(k):\n"
                "    return isinstance(k, rsa.RSAPublicKey)\n"
                "ctx = CryptContext(schemes=['bcrypt', 'md5_crypt'])\n"
                "nacl.signing.SigningKey.generate()\n"
            )
        },
    )
    result = detect(tmp_path)
    got = sorted((d.line, d.name, d.algorithm, d.curve) for d in result.detections)
    assert got == [
        (6, "ES256", "ECDSA", "P-256"),  # JOSE name -> algorithm and curve
        (7, "HS256", "HMAC", None),  # a list: one detection per algorithm
        (7, "RS256", "RSASSA-PKCS1", None),
        (8, "RSA-2048", "RSA", None),  # Cryptodome is an alias of Crypto
        (10, "RSA key", "RSA", None),  # a key type: code that handles RSA keys
        (11, "bcrypt", "bcrypt", None),
        (11, "md5_crypt", "MD5", None),
        (12, "Ed25519", "EdDSA", None),
    ]
    doc = to_cbom(result, name="a")
    assert cbom.validate(doc) == []
    es256 = next(c for c in doc["components"] if c["name"] == "ES256")
    assert es256["cryptoProperties"]["algorithmProperties"]["curve"] == "P-256"


def test_catalog_name_maps_and_providers():
    catalog = default_catalog()
    assert "cryptography" in catalog.providers("python")
    assert "jwt" not in catalog.providers("python")  # read with --deps: it shows what it uses
    assert catalog.lookup("python", "Cryptodome.Cipher.AES.new") is catalog.lookup(
        "python", "Crypto.Cipher.AES.new"
    )
    with pytest.raises(CatalogError, match="unknown name_map"):
        Catalog.from_data(
            {"python": [{"call": "x.y", "from_arg": {"index": 0}, "label": "x", "name_map": "no"}]}
        )
    with pytest.raises(CatalogError, match="unknown algorithm 'NOPE'"):
        Catalog.from_data({"name_maps": {"m": {"X": "NOPE"}}})


def test_python_getattr_and_configured_defaults(tmp_path):
    _write(
        tmp_path,
        {
            "t.py": (
                "import hashlib\n"
                "def token(opts):\n"
                "    h = getattr(hashlib, opts.get('hash_type', 'md5'))\n"
                "    g = getattr(hashlib, 'sha1')\n"
                "    return getattr(hashlib, opts['hash'])\n"
                "hashlib.new(os.environ.get('ALG', 'sha256'))\n"
            )
        },
    )
    assert _found(tmp_path) == [
        ("t.py", 3, "hashlib getattr (algorithm set at run time, default 'md5')", ("algorithm",)),
        ("t.py", 4, "sha1", ()),
        ("t.py", 5, "hashlib getattr (algorithm not resolved)", ("algorithm",)),
        ("t.py", 6, "hashlib.new (algorithm set at run time, default 'sha256')", ("algorithm",)),
    ]

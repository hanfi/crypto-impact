from __future__ import annotations

import pytest

from crypto_impact.owners import load_codeowners, normalize_path, owners_for, parse_codeowners

CODEOWNERS = """
# Default owners
*                       @org/everyone
*.py                    @org/python
/build/logs/            @org/ops
docs/*                  docs@example.com
apps/                   @org/apps
**/crypto/**            @org/security
/src/vendored/
[GitLab section]
/src/payments/          @org/payments @alice
"""


@pytest.fixture(scope="module")
def rules():
    return parse_codeowners(CODEOWNERS)


@pytest.mark.parametrize(
    ("path", "owners"),
    [
        ("README.md", ("@org/everyone",)),
        ("tool/x.py", ("@org/python",)),
        ("build/logs/a/b.log", ("@org/ops",)),
        ("sub/build/logs/a.log", ("@org/everyone",)),  # anchored to the root
        ("docs/index.md", ("docs@example.com",)),
        ("docs/api/index.md", ("@org/everyone",)),  # docs/* is not recursive
        ("x/apps/main.go", ("@org/apps",)),  # apps/ matches at any depth
        ("lib/crypto/rsa/keys.go", ("@org/security",)),
        ("src/vendored/lib.py", ()),  # a rule without owner clears ownership
        ("./src/payments/sign.py", ("@org/payments", "@alice")),  # last match wins
    ],
)
def test_owners_last_match_wins(rules, path, owners):
    assert owners_for(path, rules) == owners


def test_normalize_path():
    assert normalize_path("./a/./b.py") == "a/./b.py"
    assert normalize_path("\\src\\x.py") == "src/x.py"


def test_load_codeowners_lookup_order(tmp_path):
    assert load_codeowners(tmp_path) == (None, [])
    (tmp_path / "CODEOWNERS").write_text("* @root\n")
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "CODEOWNERS").write_text("* @github\n")
    name, rules = load_codeowners(tmp_path)
    assert name == ".github/CODEOWNERS"
    assert rules[0].owners == ("@github",)

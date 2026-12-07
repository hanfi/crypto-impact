"""Built-in source detector: calls to known crypto APIs in Python, Go and Java.

The detector reads source files (it never builds or runs the project), resolves each call to a
fully-qualified name through the file's imports, and looks it up in the catalog
(``data/detector-catalog.yaml``). Arguments that fix a parameter (key size, curve, JCA algorithm
string) are read when they are literals or same-file constants; otherwise the asset is still
reported, with the parameter marked as not resolved.

Python is parsed with the standard library ``ast``; Go and Java with tree-sitter grammars.
The result is a CycloneDX 1.7 CBOM, with relative paths and line numbers.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
import uuid
from collections import Counter, deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

from . import __version__
from .cbom import (
    ALGORITHM_PROPERTY,
    DEPENDENCY_PATH_PROPERTY,
    DEPENDENCY_PREFIX,
    DEPENDENCY_PROPERTY,
    DETECTOR_CATALOG_PROPERTY,
    NOT_INSPECTED_PROPERTY,
    REACHABLE_PROPERTY,
    RUNTIME_DEFAULTS_PROPERTY,
    UNRESOLVED_PROPERTY,
)
from .dependencies import (
    Package,
    PythonEnvironment,
    absolute_import,
    is_project_copy,
    matches,
)
from .resources import load_yaml
from .taxonomy import Taxonomy, cyclonedx_algorithm_families, default_taxonomy

LANGUAGES = {".py": "python", ".go": "go", ".java": "java"}
"""Languages the detector reads, by file extension."""

NOT_INSPECTED = {
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".cs": "C#", ".rb": "Ruby", ".php": "PHP", ".rs": "Rust", ".kt": "Kotlin", ".kts": "Kotlin",
    ".scala": "Scala", ".swift": "Swift", ".c": "C", ".h": "C/C++", ".cc": "C++",
    ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".m": "Objective-C", ".mm": "Objective-C",
    ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".lua": "Lua",
    ".pl": "Perl", ".pm": "Perl",
}  # fmt: skip
"""Source languages recognised but not read: reported as not inspected."""

SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "__pycache__",
        ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle", ".idea",
        "target", "build", "dist", "site-packages", ".scannerwork",
    }
)  # fmt: skip
"""Dependency, build-output and tool directories (not the project's own code)."""

MAX_FILE_BYTES = 2_000_000
"""Larger files are skipped (generated code, bundles)."""

_TEST_PATH = re.compile(
    r"(^|/)(tests?|testdata|testing|__tests__|src/test)(/|$)"
    r"|_test\.go$|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$"
    r"|(Test|Tests|IT)\.java$"
)


def is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH.search(rel))


# --------------------------------------------------------------------------- catalog


class CatalogError(ValueError):
    pass


@dataclass(frozen=True)
class ArgSpec:
    """Where an argument is: by position, by keyword, or either."""

    index: int | None = None
    keyword: str | None = None


@dataclass(frozen=True)
class Rule:
    call: str
    algorithm: str | None = None
    name: str | None = None
    primitive: str | None = None
    key_size: ArgSpec | None = None
    curve: ArgSpec | None = None
    from_arg: ArgSpec | None = None
    label: str | None = None
    curve_name: str | None = None
    name_map: str | None = None
    """With from_arg: table (catalog ``name_maps``) turning the literal into an algorithm."""


@dataclass(frozen=True)
class Mapped:
    """A name-map entry: "ES256" -> ECDSA on P-256."""

    algorithm: str
    curve: str | None = None
    primitive: str | None = None


_RULE_KEYS = frozenset(Rule.__dataclass_fields__)
_ARG_KEYS = ("key_size", "curve", "from_arg")


class Catalog:
    def __init__(
        self,
        version: str,
        rules: Mapping[str, list[Rule]],
        name_maps: Mapping[str, Mapping[str, Mapped]] | None = None,
        aliases: Mapping[str, Mapping[str, str]] | None = None,
        providers: Mapping[str, Sequence[str]] | None = None,
    ) -> None:
        self.version = version
        self._providers = {lang: frozenset(p) for lang, p in (providers or {}).items()}
        self.name_maps = dict(name_maps or {})
        self._aliases = {lang: dict(a) for lang, a in (aliases or {}).items()}
        self._exact: dict[str, dict[str, Rule]] = {}
        self._prefix: dict[str, list[tuple[str, Rule]]] = {}
        self._classes: dict[str, set[str]] = {}
        for lang, lang_rules in rules.items():
            exact = self._exact.setdefault(lang, {})
            prefix = self._prefix.setdefault(lang, [])
            classes = self._classes.setdefault(lang, set())
            for rule in lang_rules:
                call = rule.call.removeprefix("new ")
                classes.add(call.rsplit(".", 1)[0] if rule.call == call else call)
                if rule.call.endswith(".*"):
                    prefix.append((rule.call[:-1], rule))
                else:
                    exact[rule.call] = rule

    def lookup(self, lang: str, name: str) -> Rule | None:
        for alias, target in self._aliases.get(lang, {}).items():
            if name == alias or name.startswith(alias + "."):
                name = target + name[len(alias) :]
                break
        rule = self._exact.get(lang, {}).get(name)
        if rule is not None:
            return rule
        for prefix, candidate in self._prefix.get(lang, ()):
            if name.startswith(prefix) and "." not in name[len(prefix) :]:
                return candidate
        return None

    def providers(self, lang: str) -> frozenset[str]:
        """Top-level modules of the libraries that implement the algorithms (not read in deps)."""
        return self._providers.get(lang, frozenset())

    def roots(self, lang: str) -> set[str]:
        """Top-level modules / packages the rules of a language are about."""
        names = list(self._exact.get(lang, {})) + [p for p, _ in self._prefix.get(lang, ())]
        roots = {n.removeprefix("new ").split(".")[0] for n in names}
        return roots | {a.split(".")[0] for a in self._aliases.get(lang, {})}

    def has_class(self, lang: str, qualified: str) -> bool:
        """True if some rule is about this class (Java wildcard-import resolution)."""
        return qualified in self._classes.get(lang, ())

    @classmethod
    def from_data(cls, data: Mapping[str, Any], taxonomy: Taxonomy | None = None) -> Catalog:
        tax = taxonomy or default_taxonomy()
        known = tax.known_algorithms()
        problems: list[str] = []
        rules: dict[str, list[Rule]] = {}
        name_maps: dict[str, dict[str, Mapped]] = {}
        for map_name, entries in (data.get("name_maps") or {}).items():
            table = name_maps[map_name] = {}
            for literal, entry in (entries or {}).items():
                spec = {"algorithm": entry} if isinstance(entry, str) else entry
                if not isinstance(spec, dict) or not set(spec) <= set(Mapped.__dataclass_fields__):
                    problems.append(f"name_maps.{map_name}.{literal}: algorithm or mapping")
                    continue
                if spec.get("algorithm") not in known:
                    alg = spec.get("algorithm")
                    problems.append(f"name_maps.{map_name}.{literal}: unknown algorithm {alg!r}")
                    continue
                table[str(literal)] = Mapped(**spec)
        for lang in LANGUAGES.values():
            seen: set[str] = set()
            for i, raw in enumerate(data.get(lang) or []):
                where = f"{lang}[{i}]"
                if not isinstance(raw, dict) or not isinstance(raw.get("call"), str):
                    problems.append(f"{where}: a rule is a mapping with a 'call'")
                    continue
                where = f"{lang} {raw['call']}"
                if extra := set(raw) - _RULE_KEYS:
                    problems.append(f"{where}: unknown field(s) {sorted(extra)}")
                    continue
                if raw["call"] in seen:
                    problems.append(f"{where}: duplicate rule")
                seen.add(raw["call"])
                alg = raw.get("algorithm")
                if alg is not None and alg not in known:
                    problems.append(f"{where}: unknown algorithm {alg!r}")
                kinds = sum(bool(raw.get(k)) for k in ("algorithm", "from_arg", "curve_name"))
                if kinds > 1:
                    problems.append(f"{where}: algorithm, from_arg and curve_name are exclusive")
                elif kinds == 0 and not raw.get("label"):
                    problems.append(f"{where}: needs algorithm, from_arg, curve_name or label")
                if raw.get("from_arg") and not raw.get("label"):
                    problems.append(f"{where}: from_arg needs a label")
                if raw.get("name_map") and raw["name_map"] not in name_maps:
                    problems.append(f"{where}: unknown name_map {raw['name_map']!r}")
                if raw.get("name_map") and not raw.get("from_arg"):
                    problems.append(f"{where}: name_map needs from_arg")
                specs = {}
                for key in _ARG_KEYS:
                    spec = raw.get(key)
                    if spec is None:
                        continue
                    if (
                        not isinstance(spec, dict)
                        or not set(spec) <= {"index", "keyword"}
                        or not spec
                    ):
                        problems.append(f"{where}: {key} is {{index: N, keyword: name}}")
                        continue
                    specs[key] = ArgSpec(spec.get("index"), spec.get("keyword"))
                rules.setdefault(lang, []).append(Rule(**{**raw, **specs}))
        aliases = data.get("aliases") or {}
        if not isinstance(aliases, dict) or not all(isinstance(v, dict) for v in aliases.values()):
            problems.append("aliases: {language: {module: module it stands for}}")
            aliases = {}
        providers = data.get("providers") or {}
        if not isinstance(providers, dict) or not all(
            isinstance(v, list) for v in providers.values()
        ):
            problems.append("providers: {language: [top-level module, ...]}")
            providers = {}
        if problems:
            raise CatalogError("invalid detector catalog:\n  " + "\n  ".join(problems))
        return cls(str(data.get("version", "")), rules, name_maps, aliases, providers)


@cache
def default_catalog() -> Catalog:
    return Catalog.from_data(load_yaml("detector-catalog.yaml"))


# --------------------------------------------------------------------------- parsed calls


@dataclass(frozen=True)
class Value:
    """A resolved argument: a literal, or the qualified name of a call or symbol.

    ``default``: the default of the parameter passed here; callers may pass something else.
    """

    literal: Literal | None = None
    symbol: str | None = None
    default: Literal | None = None


@dataclass(frozen=True)
class Call:
    callee: str
    line: int
    start: tuple[int, int]
    end: tuple[int, int]
    args: tuple[Value | None, ...] = ()
    kwargs: Mapping[str, Value | None] = field(default_factory=dict)

    def arg(self, spec: ArgSpec) -> Value | None:
        if spec.keyword and spec.keyword in self.kwargs:
            return self.kwargs[spec.keyword]
        if spec.index is not None and spec.index < len(self.args):
            return self.args[spec.index]
        return None

    def contains(self, other: Call) -> bool:
        return self.start <= other.start and other.end <= self.end and self != other


Literal = str | int | tuple[str, ...]


def _unique_constants(pairs: Iterator[tuple[str, str | int]]) -> dict[str, str | int]:
    """Name -> value, dropping names bound to more than one value."""
    values: dict[str, str | int] = {}
    ambiguous: set[str] = set()
    for name, value in pairs:
        if name in values and values[name] != value:
            ambiguous.add(name)
        values.setdefault(name, value)
    return {k: v for k, v in values.items() if k not in ambiguous}


# -- Python


def python_calls(source: bytes) -> list[Call]:
    return python_file(source)[0]


def python_file(
    source: bytes, *, collect_calls: bool = True
) -> tuple[list[Call], list[tuple[str, int]]]:
    """Calls, and imports as (module, line); relative imports keep their leading dots."""
    tree = ast.parse(source)
    imports: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imports.append((a.name, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            base = "." * node.level + (node.module or "")
            for a in node.names:
                if a.name == "*":
                    imports.append((base, node.lineno))
                    continue
                sep = "" if base.endswith(".") else "."
                imports.append((f"{base}{sep}{a.name}", node.lineno))

    if not collect_calls:
        return [], imports

    module_scope = _PyScope.of_body(tree.body)
    classes = {
        n.name: _PyScope.of_body(n.body) for n in ast.walk(tree) if isinstance(n, ast.ClassDef)
    }

    def dotted(node: ast.expr, scopes: tuple[_PyScope, ...]) -> str | None:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            for scope in reversed(scopes):
                if node.id in scope.bound:
                    alias = scope.aliases.get(node.id)
                    return ".".join([alias, *reversed(parts)]) if alias else None
        return None

    def span(node: ast.expr) -> tuple[tuple[int, int], tuple[int, int]]:
        end = (node.end_lineno or node.lineno, node.end_col_offset or 0)
        return (node.lineno, node.col_offset), end

    calls: list[Call] = []
    callees: set[int] = set()

    def visit(node: ast.AST, scopes: tuple[_PyScope, ...], cls: str | None) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            # Defaults, decorators, and annotations are not in the function's local scope.
            visit(node.args, scopes, cls)
            if not isinstance(node, ast.Lambda):
                for child in node.decorator_list:
                    visit(child, scopes, cls)
                if node.returns is not None:
                    visit(node.returns, scopes, cls)
            inner = (*_lexical_scopes(scopes), _PyScope.of_function(node))
            body = node.body if isinstance(node.body, list) else [node.body]
            for child in body:
                visit(child, inner, cls)
            return
        if isinstance(node, ast.ClassDef):
            for child in [*node.decorator_list, *node.bases, *node.keywords]:
                visit(child, scopes, cls)
            inner = (*_lexical_scopes(scopes), _PyScope.of_body(node.body, class_body=True))
            for child in node.body:
                visit(child, inner, node.name)
            return
        if isinstance(node, ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp):
            first, *rest = node.generators
            visit(first.iter, scopes, cls)  # only the outermost iterable uses the outer scope
            bound = {name for gen in node.generators for name in _target_names(gen.target)}
            inner = (*_lexical_scopes(scopes), _PyScope(bound=bound))
            for cond in first.ifs:
                visit(cond, inner, cls)
            for gen in rest:
                visit(gen.iter, inner, cls)
                for cond in gen.ifs:
                    visit(cond, inner, cls)
            for child in (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,):
                visit(child, inner, cls)
            return
        if isinstance(node, ast.Attribute):
            callees.add(id(node.value))  # the inner part of a.b.c is not a reference itself
        if isinstance(node, ast.Call):
            callees.add(id(node.func))
            name = dotted(node.func, scopes)
            args = node.args
            # getattr(hashlib, name): the algorithm is chosen at run time
            is_getattr = isinstance(node.func, ast.Name) and node.func.id == "getattr"
            shadowed = is_getattr and any("getattr" in scope.bound for scope in scopes)
            if is_getattr and not shadowed and len(node.args) >= 2:
                target = dotted(node.args[0], scopes)
                if target is not None:
                    callees.add(id(node.args[0]))
                    name = f"{target}.<getattr>"
                    args = args[1:]
            if name is not None:
                start, end = span(node)

                def value(arg: ast.expr) -> Value | None:
                    return _py_value(arg, scopes, classes, cls, lambda expr: dotted(expr, scopes))

                calls.append(
                    Call(
                        name,
                        node.lineno,
                        start,
                        end,
                        tuple(None if isinstance(a, ast.Starred) else value(a) for a in args),
                        {k.arg: value(k.value) for k in node.keywords if k.arg},
                    )
                )
        if (
            isinstance(node, ast.Name | ast.Attribute)
            and isinstance(node.ctx, ast.Load)
            and id(node) not in callees
            and (name := dotted(node, scopes))
        ):
            start, end = span(node)
            calls.append(Call(name, node.lineno, start, end))
        for child in ast.iter_child_nodes(node):
            visit(child, scopes, cls)

    visit(tree, (module_scope,), None)
    return calls, imports


@dataclass
class _PyScope:
    """Names of one scope whose value is known: bound once, to a literal."""

    constants: dict[str, Literal] = field(default_factory=dict)
    defaults: dict[str, Literal] = field(default_factory=dict)
    """Parameters with a literal default (and no other binding): a guess, not a value."""
    bound: set[str] = field(default_factory=set)
    """Every name bound in the scope (a local hides the outer name)."""
    aliases: dict[str, str] = field(default_factory=dict)
    class_body: bool = False

    @classmethod
    def of_body(cls, body: list[ast.stmt], *, class_body: bool = False) -> _PyScope:
        scope = cls(class_body=class_body)
        counts: Counter[str] = Counter()
        literals: dict[str, Literal] = {}
        imports: dict[str, set[str]] = {}
        for node in _scope_nodes(body):
            if isinstance(node, ast.Import | ast.ImportFrom):
                for name, symbol in _import_aliases(node):
                    imports.setdefault(name, set()).add(symbol)
            for name, lit in _bindings(node):
                counts[name] += 1
                if lit is not None:
                    literals[name] = lit
        scope.bound = set(counts) | imports.keys()
        scope.constants = {n: v for n, v in literals.items() if counts[n] == 1 and n not in imports}
        scope.aliases = {
            n: next(iter(symbols))
            for n, symbols in imports.items()
            if len(symbols) == 1 and not counts[n]
        }
        return scope

    @classmethod
    def of_function(cls, fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> _PyScope:
        body = fn.body if isinstance(fn.body, list) else [ast.Expr(fn.body)]
        scope = cls.of_body(body)
        a = fn.args
        positional = [*a.posonlyargs, *a.args]
        params = [*positional, *a.kwonlyargs, *(p for p in (a.vararg, a.kwarg) if p)]
        names = [p.arg for p in positional]
        tail = names[len(names) - len(a.defaults) :]
        defaults = dict(zip(tail, a.defaults, strict=True))
        kw = zip(a.kwonlyargs, a.kw_defaults, strict=True)
        defaults |= {p.arg: d for p, d in kw if d is not None}
        for p in params:
            if p.arg in scope.bound:  # reassigned in the body: neither constant nor default
                scope.constants.pop(p.arg, None)
                scope.aliases.pop(p.arg, None)
            elif p.arg in defaults and (lit := _py_literal(defaults[p.arg])) is not None:
                scope.defaults[p.arg] = lit
        scope.bound |= {p.arg for p in params}
        return scope


def _lexical_scopes(scopes: tuple[_PyScope, ...]) -> tuple[_PyScope, ...]:
    # Class namespaces are not enclosing scopes for methods, comprehensions or nested classes.
    return tuple(scope for scope in scopes if not scope.class_body)


def _import_aliases(node: ast.Import | ast.ImportFrom) -> Iterator[tuple[str, str]]:
    for alias in node.names:
        if isinstance(node, ast.Import):
            root = alias.name.split(".")[0]
            yield alias.asname or root, alias.name if alias.asname else root
        elif alias.name != "*":
            prefix = "." * node.level + (f"{node.module}." if node.module else "")
            yield alias.asname or alias.name, prefix + alias.name


def _target_names(target: ast.AST) -> Iterator[str]:
    for node in ast.walk(target):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store | ast.Del):
            yield node.id


def _scope_nodes(body: list[ast.stmt]) -> Iterator[ast.AST]:
    """Nodes of a scope, not entering nested functions, classes or comprehensions."""
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        yield node
        if isinstance(
            node,
            ast.FunctionDef
            | ast.AsyncFunctionDef
            | ast.Lambda
            | ast.ClassDef
            | ast.ListComp
            | ast.SetComp
            | ast.DictComp
            | ast.GeneratorExp,
        ):
            continue
        stack.extend(ast.iter_child_nodes(node))


_TWICE = 2  # a name bound in a way we do not follow counts as bound more than once


def _bindings(node: ast.AST) -> Iterator[tuple[str, Literal | None]]:
    if isinstance(node, ast.Assign):
        lit = _py_literal(node.value) if len(node.targets) == 1 else None
        for target in node.targets:
            if isinstance(target, ast.Name):
                yield target.id, lit
            else:
                for name in _target_names(target):
                    yield name, None
    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        yield node.target.id, _py_literal(node.value) if node.value else None
    elif isinstance(node, ast.AugAssign | ast.For | ast.AsyncFor | ast.NamedExpr):
        for name in _target_names(node.target):
            for _ in range(_TWICE):
                yield name, None
    elif isinstance(node, ast.withitem) and node.optional_vars is not None:
        for name in _target_names(node.optional_vars):
            yield name, None
    elif isinstance(node, ast.TypeAlias):
        yield node.name.id, None
    elif isinstance(node, ast.ExceptHandler) and node.name:
        yield node.name, None
    elif isinstance(node, ast.Global | ast.Nonlocal):
        for name in node.names:
            for _ in range(_TWICE):
                yield name, None
    elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        yield node.name, None
    elif isinstance(node, ast.Delete):
        for target in node.targets:
            for name in _target_names(target):
                yield name, None
    elif isinstance(node, ast.MatchAs | ast.MatchStar) and node.name:
        yield node.name, None
    elif isinstance(node, ast.MatchMapping) and node.rest:
        yield node.rest, None


def _py_value(
    node: ast.expr,
    scopes: tuple[_PyScope, ...],
    classes: Mapping[str, _PyScope],
    cls: str | None,
    dotted: Callable[[ast.expr], str | None],
) -> Value | None:
    lit = _py_literal(node)
    if lit is not None:
        return Value(literal=lit)
    if isinstance(node, ast.Name):
        for scope in reversed(scopes):
            if node.id in scope.constants:
                return Value(literal=scope.constants[node.id])
            if node.id in scope.defaults:
                return Value(default=scope.defaults[node.id])
            if node.id in scope.bound:
                break  # cannot use an outer constant; a local import may still give a symbol
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        owner = node.value.id
        target = cls if owner in ("self", "cls") else owner
        if target in classes and node.attr in classes[target].constants:
            return Value(literal=classes[target].constants[node.attr])
    if isinstance(node, ast.Call):
        # opts.get("hash_type", "sha256"), os.environ.get(...): a configured value whose
        # default is known
        func = node.func
        is_get = isinstance(func, ast.Attribute) and func.attr in ("get", "getenv", "setdefault")
        if is_get and len(node.args) == 2 and (lit := _py_literal(node.args[1])) is not None:
            return Value(default=lit)
        node = node.func
    if isinstance(node, ast.Name | ast.Attribute) and (name := dotted(node)):
        return Value(symbol=name)
    return None


def _py_literal(node: ast.expr | None) -> Literal | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str | int):
        return None if isinstance(node.value, bool) else node.value
    if isinstance(node, ast.List | ast.Tuple | ast.Set) and node.elts:
        items = [e.value for e in node.elts if isinstance(e, ast.Constant)]
        if len(items) == len(node.elts) and all(isinstance(i, str) for i in items):
            return tuple(items)
    return None


# -- tree-sitter helpers


@cache
def _parser(lang: str) -> Any:
    from tree_sitter import Language, Parser

    if lang == "go":
        import tree_sitter_go as grammar
    else:
        import tree_sitter_java as grammar
    return Parser(Language(grammar.language()))


def _text(node: Any) -> str:
    return node.text.decode("utf-8", errors="replace")


def _walk(node: Any) -> Iterator[Any]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _ts_literal(node: Any) -> str | int | None:
    kind = node.type
    if kind in ("interpreted_string_literal", "raw_string_literal", "string_literal"):
        text = _text(node)
        return text[1:-1] if len(text) >= 2 else None
    if kind in ("int_literal", "decimal_integer_literal"):
        try:
            return int(_text(node).replace("_", "").rstrip("lL"))
        except ValueError:
            return None
    return None


def _ts_args(node: Any | None) -> list[Any]:
    if node is None:
        return []
    return [
        c for c in node.named_children if c.type not in ("comment", "line_comment", "block_comment")
    ]


# -- Go


def go_calls(source: bytes) -> list[Call]:
    root = _parser("go").parse(source).root_node
    aliases: dict[str, str] = {}
    pairs: list[tuple[str, str | int]] = []
    for node in _walk(root):
        if node.type == "import_spec":
            path_node = node.child_by_field_name("path")
            if path_node is None:
                continue
            path = str(_ts_literal(path_node) or "")
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                alias = _text(name_node)
            else:
                segments = path.split("/")
                last = segments[-1]
                alias = segments[-2] if re.fullmatch(r"v\d+", last) and len(segments) > 1 else last
            if alias not in ("_", "."):
                aliases[alias] = path
        elif node.type in ("const_spec", "var_spec"):
            names = [c for c in node.children_by_field_name("name")]
            values = node.child_by_field_name("value")
            if values is None:
                continue
            exprs = _ts_args(values)
            for name, expr in zip(names, exprs, strict=False):
                if (lit := _ts_literal(expr)) is not None:
                    pairs.append((_text(name), lit))
    constants = _unique_constants(iter(pairs))

    def qualified(node: Any) -> str | None:
        if node.type != "selector_expression":
            return None
        operand, member = node.child_by_field_name("operand"), node.child_by_field_name("field")
        if operand is None or member is None or operand.type != "identifier":
            return None
        path = aliases.get(_text(operand))
        return f"{path}.{_text(member)}" if path else None

    def value(node: Any) -> Value | None:
        lit = _ts_literal(node)
        if lit is not None:
            return Value(literal=lit)
        if node.type == "identifier" and _text(node) in constants:
            return Value(literal=constants[_text(node)])
        if node.type == "call_expression":
            node = node.child_by_field_name("function")
        if node is not None and (name := qualified(node)):
            return Value(symbol=name)
        return None

    calls: list[Call] = []
    callees: set[tuple[int, int]] = set()
    for node in _walk(root):
        if node.type != "call_expression":
            continue
        function = node.child_by_field_name("function")
        if function is None:
            continue
        callees.add((function.start_byte, function.end_byte))
        name = qualified(function)
        if name is None:
            continue
        args = tuple(value(a) for a in _ts_args(node.child_by_field_name("arguments")))
        calls.append(Call(name, node.start_point[0] + 1, node.start_point, node.end_point, args))
    for node in _walk(root):
        if node.type != "selector_expression" or (node.start_byte, node.end_byte) in callees:
            continue
        if name := qualified(node):
            calls.append(Call(name, node.start_point[0] + 1, node.start_point, node.end_point))
    return calls


# -- Java


_JAVA_IMPORT = re.compile(r"import\s+(static\s+)?([\w.]+?)(\.\*)?\s*;")


def java_calls(source: bytes, catalog: Catalog) -> list[Call]:
    root = _parser("java").parse(source).root_node
    explicit: dict[str, str] = {}
    wildcards: list[str] = []
    pairs: list[tuple[str, str | int]] = []
    for node in _walk(root):
        if node.type == "import_declaration":
            match = _JAVA_IMPORT.match(_text(node))
            if not match or match.group(1):
                continue
            if match.group(3):
                wildcards.append(match.group(2))
            else:
                explicit[match.group(2).rsplit(".", 1)[-1]] = match.group(2)
        elif node.type == "variable_declarator":
            name, val = node.child_by_field_name("name"), node.child_by_field_name("value")
            if name is not None and val is not None and (lit := _ts_literal(val)) is not None:
                pairs.append((_text(name), lit))
    constants = _unique_constants(iter(pairs))

    def resolve_class(text: str) -> str | None:
        text = re.sub(r"<.*>", "", text).strip()
        if "." in text:
            return text
        if text in explicit:
            return explicit[text]
        for package in wildcards:
            if catalog.has_class("java", f"{package}.{text}"):
                return f"{package}.{text}"
        return None

    def value(node: Any) -> Value | None:
        lit = _ts_literal(node)
        if lit is not None:
            return Value(literal=lit)
        if node.type == "identifier" and _text(node) in constants:
            return Value(literal=constants[_text(node)])
        return None

    calls: list[Call] = []
    for node in _walk(root):
        if node.type == "method_invocation":
            obj, method = node.child_by_field_name("object"), node.child_by_field_name("name")
            if obj is None or method is None or obj.type not in ("identifier", "field_access"):
                continue
            cls = resolve_class(_text(obj))
            if cls is None:
                continue
            name = f"{cls}.{_text(method)}"
        elif node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            cls = resolve_class(_text(type_node)) if type_node is not None else None
            if cls is None:
                continue
            name = f"new {cls}"
        else:
            continue
        args = tuple(value(a) for a in _ts_args(node.child_by_field_name("arguments")))
        calls.append(Call(name, node.start_point[0] + 1, node.start_point, node.end_point, args))
    return calls


# --------------------------------------------------------------------------- detection


@dataclass(frozen=True)
class Detection:
    path: str
    line: int
    symbol: str
    name: str
    algorithm: str | None = None
    primitive: str | None = None
    key_size: int | None = None
    curve: str | None = None
    unresolved: tuple[str, ...] = ()
    dependency: str | None = None
    """Package label ("paramiko 3.5.0") when found inside a dependency."""
    reachable: bool = True
    """False for dependency code that no static import chain from the project reaches."""
    runtime_defaults: tuple[tuple[str, Literal], ...] = ()


def _detections(lang: str, path: str, calls: list[Call], catalog: Catalog) -> list[Detection]:
    matched = [(c, r) for c in calls if (r := catalog.lookup(lang, c.callee)) is not None]
    found = [(c, r) for c, r in matched if not r.curve_name]
    result = []
    for call, rule in found:
        result += _detection(lang, path, call, rule, catalog)
    for call, rule in matched:
        if rule.curve_name and not any(outer.contains(call) for outer, _ in found):
            name = f"EC {rule.curve_name}"
            result.append(
                Detection(path, call.line, call.callee, name, "EC", curve=rule.curve_name)
            )
    return result


def _default_note(what: str, value: Value | None) -> str:
    """ "(key size set at run time, default 2048)" when only a default is known."""
    if value is not None and value.default is not None:
        return f" ({what} set at run time, default {value.default!r})"
    return ""


def _detection(lang: str, path: str, call: Call, rule: Rule, catalog: Catalog) -> list[Detection]:
    """One detection, or one per algorithm when the argument is a list of names."""
    names: list[tuple[str, Mapped | None]] = []
    unresolved: list[str] = []
    defaults: dict[str, Literal] = {}

    def mark_unresolved(what: str, value: Value | None) -> str:
        unresolved.append(what)
        if value is not None and value.default is not None:
            defaults[what] = value.default
        return _default_note(what, value)

    if rule.from_arg:
        v = call.arg(rule.from_arg)
        literal = v.literal if v is not None else None
        items = (literal,) if isinstance(literal, str) else literal
        items = items if isinstance(items, tuple) else ()
        table = catalog.name_maps.get(rule.name_map or "", {})
        names = [(i, table.get(i)) for i in items if i]
        if not names:
            note = mark_unresolved("algorithm", v) or " (algorithm not resolved)"
            names = [(f"{rule.label}{note}", None)]
    elif not rule.algorithm:
        names = [(f"{rule.label} (algorithm not visible here)", None)]
        unresolved.append("algorithm")
    else:
        names = [(rule.name or rule.algorithm, None)]

    suffix = ""
    key_size = None
    if rule.key_size:
        v = call.arg(rule.key_size)
        if v is not None and isinstance(v.literal, int):
            key_size = v.literal
            suffix = f"-{key_size}"
        else:
            suffix = mark_unresolved("key size", v)
    curve = None
    if rule.curve:
        v = call.arg(rule.curve)
        if v is not None and isinstance(v.literal, str):
            curve = v.literal
        elif v is not None and v.symbol and (r := catalog.lookup(lang, v.symbol)) and r.curve_name:
            curve = r.curve_name
        if curve:
            suffix += f" {curve}"
        else:
            suffix += mark_unresolved("curve", v)

    result = []
    for name, mapped in names:
        algorithm = mapped.algorithm if mapped else rule.algorithm
        result.append(
            Detection(
                path,
                call.line,
                call.callee,
                name + suffix,
                algorithm,
                (mapped.primitive if mapped else None) or rule.primitive,
                key_size,
                (mapped.curve if mapped else None) or curve,
                tuple(unresolved),
                runtime_defaults=tuple(defaults.items()),
            )
        )
    return result


@dataclass
class DetectionResult:
    detections: list[Detection] = field(default_factory=list)
    files_read: Counter[str] = field(default_factory=Counter)
    not_inspected: Counter[str] = field(default_factory=Counter)
    parse_errors: Counter[str] = field(default_factory=Counter)
    unreadable: Counter[str] = field(default_factory=Counter)
    tests_skipped: int = 0
    large_skipped: int = 0
    dependencies: list[DependencyRead] = field(default_factory=list)
    dependency_notes: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    """Crypto libraries imported by the project or its dependencies ("cryptography 46.0.3")."""

    def coverage(self) -> list[str]:
        """What was not read, one line per reason (empty if everything was read)."""
        notes = [
            f"{n} {lang} file(s): no crypto detector for this language yet"
            for lang, n in sorted(self.not_inspected.items())
        ]
        notes += [
            f"{n} {lang} file(s) could not be parsed"
            for lang, n in sorted(self.parse_errors.items())
        ]
        notes += [
            f"{n} {lang} file(s) could not be read" for lang, n in sorted(self.unreadable.items())
        ]
        if self.large_skipped:
            notes.append(
                f"{self.large_skipped} file(s) over {MAX_FILE_BYTES // 1_000_000} MB skipped"
            )
        if self.tests_skipped:
            notes.append(f"{self.tests_skipped} test file(s) skipped")
        if not self.files_read and not notes:
            notes.append("no supported source files were inspected")
        return notes + self.dependency_notes


def iter_source_files(root: Path) -> Iterator[tuple[Path, str]]:
    """(path, relative POSIX path) of regular files, outside skipped dirs; links not followed."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for filename in sorted(filenames):
            path = Path(dirpath, filename)
            if path.is_symlink() or not path.is_file():
                continue
            yield path, path.relative_to(root).as_posix()


def detect(
    root: Path,
    *,
    catalog: Catalog | None = None,
    include_tests: bool = False,
    deps: Sequence[Path] = (),
    dep_patterns: Sequence[str] = (),
) -> DetectionResult:
    """Detect crypto API calls under ``root``.

    ``deps``: Python environments the user already installed. The packages the project
    imports, directly or through other packages, are read too. ``dep_patterns`` filters
    findings by distribution name glob without pruning the import graph.
    """
    catalog = catalog or default_catalog()
    envs = [PythonEnvironment.open(p) for p in deps]  # DepsError: reported by the caller
    result = DetectionResult()
    parsers: dict[str, Callable[[bytes], list[Call]]] = {
        "go": go_calls,
        "java": lambda src: java_calls(src, catalog),
    }
    imports: list[ImportSite] = []
    python_files: list[str] = []
    for path, rel in iter_source_files(root):
        suffix = path.suffix.lower()
        lang = LANGUAGES.get(suffix)
        if lang is None:
            if suffix in NOT_INSPECTED:
                result.not_inspected[NOT_INSPECTED[suffix]] += 1
            continue
        if not include_tests and is_test_path(rel):
            result.tests_skipped += 1
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                result.large_skipped += 1
                continue
            if lang == "python":
                calls, file_imports = python_file(path.read_bytes())
                imports += [ImportSite(rel, line, module) for module, line in file_imports]
                python_files.append(rel)
            else:
                calls = parsers[lang](path.read_bytes())
        except OSError:
            result.unreadable[lang.capitalize()] += 1
            continue
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            result.parse_errors[lang.capitalize()] += 1
            continue
        result.files_read[lang] += 1
        result.detections += _detections(lang, rel, calls, catalog)
    if envs:
        _detect_dependencies(envs, imports, python_files, dep_patterns, catalog, result)
    return result


# --------------------------------------------------------------------------- dependencies


@dataclass(frozen=True)
class ImportSite:
    """An import statement in the scanned project."""

    path: str
    line: int
    module: str


@dataclass
class DependencyRead:
    label: str
    files: int = 0
    detections: int = 0
    imported_at: list[ImportSite] = field(default_factory=list)
    """Where the project imports it, directly or through the packages that pull it in."""
    path: list[str] = field(default_factory=list)
    """Packages it is pulled in through, from a direct dependency (empty if direct)."""


def _detect_dependencies(
    envs: list[PythonEnvironment],
    project_imports: list[ImportSite],
    project_files: list[str],
    patterns: Sequence[str],
    catalog: Catalog,
    result: DetectionResult,
) -> None:
    # Not read: the standard library, the libraries that implement the algorithms (their
    # callers are what we look for), and the project itself if it is installed in the env.
    skip = set(sys.stdlib_module_names) | catalog.providers("python")
    Key = tuple[int, Package]
    project_copy: dict[Key, bool] = {}

    providers = catalog.providers("python")
    providers_used: set[str] = set()

    def resolve(module: str) -> list[Key]:
        top = module.split(".")[0]
        if top in providers:
            providers_used.add(top)
        if top in skip:
            return []
        keys = []
        for i, env in enumerate(envs):
            for package in env.lookup(module):
                key = (i, package)
                if key not in project_copy:
                    project_copy[key] = is_project_copy(package, env, project_files)
                if not project_copy[key]:
                    keys.append(key)
        return keys

    direct: dict[Key, set[ImportSite]] = {}
    parents: dict[Key, set[Key]] = {}
    queue: deque[Key] = deque()
    for site in project_imports:
        for key in resolve(site.module):
            if key not in direct and key not in parents:
                queue.append(key)
            direct.setdefault(key, set()).add(site)

    reads: dict[Key, DependencyRead] = {}
    first_parent: dict[Key, Key] = {}  # breadth-first: a shortest way in
    file_imports_of: dict[Path, tuple[int, list[str]]] = {}  # file -> (env, absolute imports)
    found_in: dict[Path, list[Detection]] = {}
    while queue:
        key = queue.popleft()
        if key in reads:
            continue
        env, package = envs[key[0]], key[1]
        selected = matches(package, patterns)
        read = reads[key] = DependencyRead(package.label)
        if package.editable:
            result.dependency_notes.append(
                f"{package.label}: editable install, its sources are outside the environment"
            )
        for file in package.files:
            rel = env.relative(file)
            if is_test_path(rel):
                continue
            try:
                if file.stat().st_size > MAX_FILE_BYTES:
                    result.large_skipped += 1
                    continue
                calls, file_imports = python_file(file.read_bytes(), collect_calls=selected)
            except OSError:
                result.unreadable["Python (dependencies)"] += 1
                continue
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                result.parse_errors["Python (dependencies)"] += 1
                continue
            read.files += 1
            found = _detections("python", DEPENDENCY_PREFIX + rel, calls, catalog)
            read.detections += len(found)
            found_in[file] = [replace(d, dependency=package.label) for d in found]
            current, is_package = env.module_name(file)
            absolute = [
                name
                for module, _ in file_imports
                if (name := absolute_import(module, current, is_package))
            ]
            file_imports_of[file] = (key[0], absolute)
            for module in absolute:
                for child in resolve(module):
                    if child != key:
                        parents.setdefault(child, set()).add(key)
                        if child not in reads and child not in direct and child not in first_parent:
                            first_parent[child] = key
                            queue.append(child)

    # Import sites flow down to everything a directly imported package pulls in.
    sites = {key: set(direct.get(key, ())) for key in reads}
    changed = True
    while changed:
        changed = False
        for key, ups in parents.items():
            if key not in sites:
                continue
            before = len(sites[key])
            for up in ups:
                sites[key] |= sites.get(up, set())
            changed |= len(sites[key]) != before
    # Module level: which of the files read does a static import chain reach?
    reached: set[Path] = set()
    todo = [
        f
        for site in project_imports
        if not site.module.startswith(".")
        for env in envs
        for f in env.files_for_import(site.module)
    ]
    while todo:
        file = todo.pop()
        if file in reached or file not in file_imports_of:
            continue
        reached.add(file)
        env_index, names = file_imports_of[file]
        todo += [f for name in names for f in envs[env_index].files_for_import(name)]
    for file, found in found_in.items():
        result.detections += [replace(d, reachable=file in reached) for d in found]

    for key, read in reads.items():
        read.imported_at = sorted(sites[key], key=lambda s: (s.path, s.line, s.module))
        up = first_parent.get(key)
        while up is not None and len(read.path) < len(reads):
            read.path.insert(0, up[1].label)
            up = first_parent.get(up)
    result.dependencies = sorted(
        (read for key, read in reads.items() if matches(key[1], patterns)),
        key=lambda r: r.label.lower(),
    )
    result.providers = sorted(
        {p.label for top in providers_used for env in envs for p in env.lookup(top)},
        key=str.lower,
    )


# --------------------------------------------------------------------------- CBOM


def to_cbom(
    result: DetectionResult, *, name: str, catalog: Catalog | None = None
) -> dict[str, Any]:
    """CycloneDX 1.7 CBOM: one component per distinct algorithm/parameters, with occurrences."""
    catalog = catalog or default_catalog()
    families = cyclonedx_algorithm_families()
    groups: dict[tuple[Any, ...], list[Detection]] = {}
    for d in result.detections:
        key = (
            d.name, d.algorithm, d.primitive, d.key_size, d.curve, d.unresolved, d.dependency,
            d.reachable, d.runtime_defaults,
        )  # fmt: skip
        groups.setdefault(key, []).append(d)
    imported_at = {read.label: read.imported_at for read in result.dependencies}
    dep_paths = {read.label: read.path for read in result.dependencies}

    components = []
    for key, items in sorted(groups.items(), key=lambda kv: str(kv[0])):
        first = items[0]
        ap: dict[str, Any] = {}
        if first.primitive:
            ap["primitive"] = first.primitive
        if first.algorithm in families:
            ap["algorithmFamily"] = first.algorithm
        if first.key_size is not None:
            ap["parameterSetIdentifier"] = str(first.key_size)
        if first.curve:
            ap["curve"] = first.curve
        properties = []
        if first.algorithm:
            properties.append({"name": ALGORITHM_PROPERTY, "value": first.algorithm})
        properties += [{"name": UNRESOLVED_PROPERTY, "value": what} for what in first.unresolved]
        if first.runtime_defaults:
            properties.append(
                {
                    "name": RUNTIME_DEFAULTS_PROPERTY,
                    "value": json.dumps(dict(first.runtime_defaults)),
                }
            )
        occurrences = [
            {"location": d.path, "line": d.line, "symbol": d.symbol}
            for d in sorted(set(items), key=lambda d: (d.path, d.line, d.symbol))
        ]
        if first.dependency:
            properties.append({"name": DEPENDENCY_PROPERTY, "value": first.dependency})
            if not first.reachable:
                properties.append({"name": REACHABLE_PROPERTY, "value": "false"})
            if through := dep_paths.get(first.dependency):
                chain = " > ".join([*through, first.dependency])
                properties.append({"name": DEPENDENCY_PATH_PROPERTY, "value": chain})
            # Where the project pulls the package in: the code its owners must change.
            occurrences += [
                {"location": s.path, "line": s.line, "symbol": f"import {s.module}"}
                for s in imported_at.get(first.dependency, ())
            ]
        ref = "detector-" + hashlib.sha256(repr(key).encode()).hexdigest()[:16]
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": first.name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
            "evidence": {"occurrences": occurrences},
        }
        if properties:
            component["properties"] = properties
        components.append(component)

    metadata_props = [
        {"name": DETECTOR_CATALOG_PROPERTY, "value": catalog.version},
        *(
            {"name": "crypto-impact:files-read", "value": f"{lang}: {n}"}
            for lang, n in sorted(result.files_read.items())
        ),
        *({"name": NOT_INSPECTED_PROPERTY, "value": note} for note in result.coverage()),
        *({"name": "crypto-impact:provider", "value": label} for label in result.providers),
        *(
            {
                "name": "crypto-impact:dependency-read",
                "value": f"{r.label}: {r.files} file(s), {r.detections} finding(s)",
            }
            for r in result.dependencies
        ),
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).replace(microsecond=0).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "crypto-impact-detector",
                        "version": __version__,
                    }
                ]
            },
            "component": {"type": "application", "bom-ref": "root", "name": name},
            "properties": metadata_props,
        },
        "components": components,
    }

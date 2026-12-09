"""Validación estática (AST) de los scripts de contención generados por el LLM.

Primera capa del sandbox: el script solo puede importar el SDK `soc_actions` y llamar a sus
funciones con valores simples. Se rechaza cualquier import adicional, acceso a atributos
privados, builtins peligrosos, definiciones de funciones o clases, y scripts demasiado grandes.
La segunda capa es el aislamiento del proceso (runner) y la tercera, OPA + aprobación humana.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

SDK_MODULE = "soc_actions"
SDK_FUNCTIONS = frozenset({"block_ip", "revoke_sessions", "disable_user", "isolate_host"})
SAFE_BUILTINS = frozenset({"len", "range", "str", "int", "min", "max", "sorted", "set", "list", "enumerate"})
MAX_NODES = 600
MAX_LOOP_DEPTH = 1

_ALLOWED_NODES = (
    ast.Module,
    ast.Expr,
    ast.Call,
    ast.Name,
    ast.Load,
    ast.Store,
    ast.Constant,
    ast.keyword,
    ast.Assign,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.For,
    ast.If,
    ast.Compare,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.Not,
    ast.UnaryOp,
    ast.Eq,
    ast.NotEq,
    ast.In,
    ast.NotIn,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.BinOp,
    ast.Add,
    ast.Mult,
    ast.Sub,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.ImportFrom,
    ast.alias,
    ast.Pass,
    ast.Subscript,
    ast.Index if hasattr(ast, "Index") else ast.Constant,
)


class ScriptRejected(Exception):
    pass


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    reason: str | None = None


def validate_script(source: str, max_chars: int = 6000) -> ValidationResult:
    try:
        _validate(source, max_chars)
    except ScriptRejected as exc:
        return ValidationResult(False, str(exc))
    return ValidationResult(True)


def _validate(source: str, max_chars: int) -> None:
    if len(source) > max_chars:
        raise ScriptRejected("script demasiado largo")
    if "\x00" in source:
        raise ScriptRejected("bytes nulos en el script")
    try:
        tree = ast.parse(source, mode="exec")
    except SyntaxError as exc:
        raise ScriptRejected(f"sintaxis inválida en la línea {exc.lineno}") from exc

    nodes = list(ast.walk(tree))
    if len(nodes) > MAX_NODES:
        raise ScriptRejected("script demasiado complejo")

    assigned: set[str] = set()
    imported: set[str] = set()
    for node in nodes:
        if not isinstance(node, _ALLOWED_NODES):
            raise ScriptRejected(f"construcción no permitida: {type(node).__name__}")
        if isinstance(node, ast.ImportFrom):
            if node.module != SDK_MODULE or node.level != 0:
                raise ScriptRejected("solo se permite importar soc_actions")
            for alias in node.names:
                if alias.name not in SDK_FUNCTIONS or alias.asname not in (None, alias.name):
                    raise ScriptRejected(f"import no permitido: {alias.name}")
                imported.add(alias.name)
        elif isinstance(node, ast.Name):
            if node.id.startswith("_"):
                raise ScriptRejected("nombres privados no permitidos")
            if isinstance(node.ctx, ast.Store):
                if node.id in SDK_FUNCTIONS or node.id in SAFE_BUILTINS:
                    raise ScriptRejected(f"no se puede redefinir {node.id}")
                assigned.add(node.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) > 1000:
            raise ScriptRejected("cadena demasiado larga")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            raise ScriptRejected("multiplicación no permitida (evita cadenas y listas gigantes)")

    for node in nodes:
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name):
                raise ScriptRejected("solo llamadas directas a funciones del SDK")
            name = node.func.id
            if name in SDK_FUNCTIONS:
                if name not in imported:
                    raise ScriptRejected(f"{name} no fue importada de soc_actions")
            elif name not in SAFE_BUILTINS:
                raise ScriptRejected(f"llamada no permitida: {name}")
            if any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
                raise ScriptRejected("argumentos *args/**kwargs no permitidos")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in assigned and node.id not in imported and node.id not in SAFE_BUILTINS:
                raise ScriptRejected(f"nombre desconocido: {node.id}")

    _check_loops(tree, depth=0)
    if not imported:
        raise ScriptRejected("el script no usa el SDK soc_actions")


def _check_loops(node: ast.AST, depth: int) -> None:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.For):
            if depth + 1 > MAX_LOOP_DEPTH:
                raise ScriptRejected("bucles anidados no permitidos")
            it = child.iter
            if isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.func.id == "range":
                for arg in it.args:
                    if not (isinstance(arg, ast.Constant) and isinstance(arg.value, int) and arg.value <= 50):
                        raise ScriptRejected("range() solo con constantes ≤ 50")
            _check_loops(child, depth + 1)
        else:
            _check_loops(child, depth)

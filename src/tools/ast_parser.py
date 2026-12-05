import ast
import re
from dataclasses import dataclass

from .bindings import LexicalBindings


@dataclass(frozen=True)
class DangerousUsage:
    line_number: int
    function_name: str | None
    kind: str
    snippet: str
    column: int = 1
    end_line: int | None = None


@dataclass(frozen=True)
class ASTAnalysis:
    tree: ast.AST
    call_graph: dict[str, list[str]]
    dangerous_usages: list[DangerousUsage]


def _enclosing_function(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str | None:
    current = parents.get(node)
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current.name
        current = parents.get(current)
    return None


def parse_python(source: str) -> ASTAnalysis:
    tree = ast.parse(source)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    bindings = LexicalBindings(tree)
    call_graph: dict[str, list[str]] = {}
    dangerous: list[DangerousUsage] = []
    lines = source.split("\n")
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            call_graph.setdefault(node.name, [])
        if not isinstance(node, ast.Call):
            continue
        owner = _enclosing_function(node, parents)
        if isinstance(node.func, ast.Name):
            call_graph.setdefault(owner or "<module>", []).append(node.func.id)
        kind = {
            "builtins.eval": "dangerous call: eval", "builtins.exec": "dangerous call: exec",
            "os.system": "dangerous call: system",
        }.get(bindings.qualified(node.func))
        if (isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany"}
                and node.args and isinstance(node.args[0], ast.JoinedStr)
                and any(isinstance(piece, ast.Constant) and isinstance(piece.value, str)
                        and re.search(r"(?i)\b(?:select|insert|update|delete|replace)\b", piece.value)
                        for piece in node.args[0].values)):
            kind = "formatted SQL execution"
        if kind:
            dangerous.append(DangerousUsage(
                node.lineno, owner, kind, lines[node.lineno - 1].strip(), node.col_offset + 1, node.end_lineno,
            ))
    return ASTAnalysis(tree, call_graph, dangerous)


def parse_file(path: str) -> ASTAnalysis:
    with open(path, encoding="utf-8") as handle:
        return parse_python(handle.read())

"""Recognize a narrow SQLite value-binding transformation."""
import ast
import re

from .bindings import LexicalBindings

SIMPLE_SELECT = re.compile(
    r"SELECT[ \t]+[A-Z0-9_.*, \t]+?(?:[ \t]+FROM[ \t]+[A-Z_][A-Z0-9_.]*)?"
    r"[ \t]+WHERE[ \t]+[A-Z0-9_.]+[ \t]*=[ \t]*\?"
    r"(?:[ \t]+AND[ \t]+[A-Z0-9_.]+[ \t]*=[ \t]*\?)*[ \t]*;?[ \t]*",
    re.ASCII | re.I,
)


def sqlite_receiver(expression, bindings, visited=None):
    visited = set() if visited is None else visited
    if expression in visited:
        return False
    visited.add(expression)
    if isinstance(expression, ast.Call):
        if bindings.qualified(expression.func) == "sqlite3.connect":
            return True
        return (
            isinstance(expression.func, ast.Attribute) and expression.func.attr == "cursor"
            and sqlite_receiver(expression.func.value, bindings, visited)
        )
    if isinstance(expression, ast.Name):
        event = bindings.binding(expression.id, expression)
        if not event:
            return False
        node = event.node
        if isinstance(node, ast.arg):
            return bindings.qualified(node.annotation) in {"sqlite3.Connection", "sqlite3.Cursor"}
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            return sqlite_receiver(node.value, bindings, visited)
    return False


def sqlite_parameters(tree, call):
    """Return a qmark query and ordered bindings if the receiver and SQL are supported."""
    if (not isinstance(call.func, ast.Attribute) or call.func.attr != "execute"
            or len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.JoinedStr)):
        return None
    parts = call.args[0].values
    values = [item for item in parts if isinstance(item, ast.FormattedValue)]
    if not values or any(item.conversion != -1 or item.format_spec is not None
                         or not isinstance(item.value, ast.Name) for item in values):
        return None
    if any(isinstance(part, ast.Constant) and "?" in part.value for part in parts):
        return None
    query = "".join(part.value if isinstance(part, ast.Constant) else "?" for part in parts)
    if not SIMPLE_SELECT.fullmatch(query) or not sqlite_receiver(call.func.value, LexicalBindings(tree)):
        return None
    return query, [item.value for item in values]


def supported_sql_site(source, target):
    tree = ast.parse(source)
    return any(isinstance(node, ast.Call) and node.lineno == target.line_number
               and node.col_offset + 1 == target.column and sqlite_parameters(tree, node)
               for node in ast.walk(tree))

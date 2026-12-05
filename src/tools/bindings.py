"""Conservative lexical bindings for Python scanner and patch decisions."""
import ast
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class Binding:
    node: ast.AST
    qualified: str | None = None
    conditional: bool = False


@dataclass
class Scope:
    kind: str
    parent: "Scope | None" = None
    names: dict[str, list[Binding]] = field(default_factory=lambda: defaultdict(list))
    globals: set[str] = field(default_factory=set)
    nonlocals: set[str] = field(default_factory=set)
    wildcard: bool = False


def position(node):
    return getattr(node, "lineno", 0), getattr(node, "col_offset", 0)


def bound_at(event):
    node = event.node
    return getattr(node, "end_lineno", None) or 0, getattr(node, "end_col_offset", None) or 0


class LexicalBindings(ast.NodeVisitor):
    def __init__(self, tree):
        self.module = self.current = Scope("module")
        self.scopes = {}
        self.conditional = False
        self.visit(tree)

    def visit(self, node):
        self.scopes[node] = self.current
        return super().visit(node)

    def bind(self, name, node, qualified=None):
        self.current.names[name].append(Binding(node, qualified, self.conditional))

    def visit_Global(self, node):
        self.current.globals.update(node.names)

    def visit_Nonlocal(self, node):
        self.current.nonlocals.update(node.names)

    def visit_Import(self, node):
        for item in node.names:
            self.bind(item.asname or item.name.split(".")[0], node, item.name if item.asname else item.name.split(".")[0])

    def visit_ImportFrom(self, node):
        for item in node.names:
            if item.name == "*":
                self.current.wildcard = True
            else:
                qualified = f"{node.module}.{item.name}" if node.module and not node.level else None
                self.bind(item.asname or item.name, node, qualified)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.bind(node.id, node)

    def visit_Assign(self, node):
        self.visit(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.bind(target.id, node)
            else:
                self.visit(target)

    def visit_AnnAssign(self, node):
        self.visit(node.annotation)
        if node.value:
            self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self.bind(node.target.id, node)
        else:
            self.visit(node.target)

    def visit_ExceptHandler(self, node):
        if node.name:
            self.bind(node.name, node)
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            self.bind(node.name, node)
        self.generic_visit(node)

    def visit_MatchStar(self, node):
        if node.name:
            self.bind(node.name, node)

    def visit_MatchMapping(self, node):
        if node.rest:
            self.bind(node.rest, node)
        self.generic_visit(node)

    def visit_conditional(self, node):
        previous = self.conditional
        self.conditional = True
        self.generic_visit(node)
        self.conditional = previous

    visit_If = visit_For = visit_AsyncFor = visit_While = visit_Try = visit_TryStar = visit_Match = visit_conditional

    def nested(self, kind, body, parameters=()):
        outer, conditional = self.current, self.conditional
        parent = outer.parent if outer.kind == "class" else outer
        self.current, self.conditional = Scope(kind, parent), False
        for parameter in parameters:
            self.bind(parameter.arg, parameter)
        for expression in body:
            self.visit(expression)
        self.current, self.conditional = outer, conditional

    def visit_FunctionDef(self, node):
        self.bind(node.name, node)
        for decorator in node.decorator_list:
            self.visit(decorator)
        parameters = self.signature(node.args)
        if node.returns:
            self.visit(node.returns)
        self.nested("function", node.body, parameters)

    visit_AsyncFunctionDef = visit_FunctionDef

    def signature(self, args):
        parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        parameters.extend(arg for arg in (args.vararg, args.kwarg) if arg)
        for expression in [*(arg.annotation for arg in parameters), *args.defaults, *args.kw_defaults]:
            if expression:
                self.visit(expression)
        return parameters

    def visit_Lambda(self, node):
        self.nested("function", [node.body], self.signature(node.args))

    def visit_ClassDef(self, node):
        self.bind(node.name, node)
        for expression in [*node.decorator_list, *node.bases, *node.keywords]:
            self.visit(expression)
        self.nested("class", node.body)

    def visit_ListComp(self, node):
        first, *rest = node.generators
        self.visit(first.iter)
        expressions = [first.target, *first.ifs, *rest]
        expressions.extend([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt])
        self.nested("comprehension", expressions)

    visit_SetComp = visit_GeneratorExp = visit_DictComp = visit_ListComp

    def visit_NamedExpr(self, node):
        self.visit(node.value)
        previous = self.current
        while self.current.kind == "comprehension":
            self.current = self.current.parent
        self.visit(node.target)
        self.current = previous

    def binding(self, name, node):
        start = scope = self.scopes[node]
        while scope:
            events = scope.names.get(name, ())
            if name in scope.globals and scope is not self.module:
                if events:
                    return Binding(node)
                scope = self.module
                continue
            if name in scope.nonlocals:
                if events:
                    return Binding(node)
                scope = scope.parent
                continue
            if scope is start and scope.kind in {"module", "class"}:
                events = [event for event in events if bound_at(event) < position(node)]
                if events:
                    latest = events[-1]
                    return latest if not latest.conditional else Binding(node)
            elif events:
                if len(events) == 1 and not events[0].conditional:
                    event = events[0]
                    if scope is not start or isinstance(event.node, ast.arg) or bound_at(event) < position(node):
                        return event
                if events[0].qualified and all(
                    event.qualified == events[0].qualified and not event.conditional for event in events
                ) and (scope is not start or bound_at(events[0]) < position(node)):
                    return events[0]
                return Binding(node)
            if scope.wildcard:
                return Binding(node)
            scope = scope.parent
        return None

    def qualified(self, expression):
        if isinstance(expression, ast.Name):
            binding = self.binding(expression.id, expression)
            if binding:
                return binding.qualified
            if expression.id in {"eval", "exec"}:
                return f"builtins.{expression.id}"
        if isinstance(expression, ast.Attribute):
            owner = self.qualified(expression.value)
            if owner:
                return f"{owner}.{expression.attr}"
        return None

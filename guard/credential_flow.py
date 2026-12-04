"""Narrow intraprocedural check for credential values flowing into diagnostic output."""
import ast

SENSITIVE_NAMES = ("PASSWORD", "PASSPHRASE", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY")
LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical"}


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return dotted(node.value) + "." + node.attr
    return ""


def sensitive_name(node):
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)
            and any(node.value.upper() == name or node.value.upper().endswith("_" + name)
                    for name in SENSITIVE_NAMES))


def credential_output(tree):
    hits = set()
    complete = True
    getpass_calls = {"getpass.getpass"}
    for statement in tree.body:
        if isinstance(statement, ast.ImportFrom) and statement.level == 0 and statement.module == "getpass":
            getpass_calls.update(alias.asname or alias.name for alias in statement.names if alias.name == "getpass")
    custom_print = any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "print"
                       for node in tree.body)

    def carries(expr, names):
        if expr is None:
            return False
        if isinstance(expr, ast.Name):
            return expr.id in names
        if isinstance(expr, ast.Call):
            destination = dotted(expr.func)
            if destination in getpass_calls:
                return True
            if destination in ("os.getenv", "os.environ.get") and expr.args and sensitive_name(expr.args[0]):
                return True
            # Unknown transformations, hashes and redactors are outside this rule.
            if destination == "str" and len(expr.args) == 1:
                return carries(expr.args[0], names)
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
                return (carries(expr.func.value, names) or any(carries(arg, names) for arg in expr.args)
                        or any(carries(k.value, names) for k in expr.keywords))
            return False
        if isinstance(expr, ast.Subscript) and dotted(expr.value) == "os.environ":
            return sensitive_name(expr.slice)
        if isinstance(expr, (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.Tuple, ast.List, ast.Set, ast.Dict, ast.IfExp)):
            return any(carries(child, names) for child in ast.iter_child_nodes(expr))
        return False

    def sinks(expr, names):
        if expr is None:
            return
        for call in ast.walk(expr):
            if not isinstance(call, ast.Call):
                continue
            dest = dotted(call.func)
            if (dest == "print" and not custom_print) or (dest.startswith("logging.") and dest[8:] in LOG_METHODS):
                if any(carries(arg, names) for arg in call.args) or any(carries(k.value, names) for k in call.keywords):
                    hits.add(call.lineno)

    def block(statements, names):
        nonlocal complete
        for node in statements:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                block(node.body, set())
            elif isinstance(node, ast.If):
                sinks(node.test, names)
                names = block(node.body, names.copy()) | block(node.orelse, names.copy())
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                sinks(node.value, names)
                tainted = carries(node.value, names)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        if tainted:
                            names.add(target.id)
                        elif node.value is not None:
                            names.discard(target.id)
                    elif tainted:
                        complete = False
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                sinks(node.value, names)
                if carries(node.value, names):
                    names.add(node.target.id)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar, ast.With, ast.AsyncWith, ast.Match)):
                # A skip must not turn a previously observed finding into a verified clearance.
                complete = False
            else:
                sinks(node, names)
        return names

    block(tree.body, set())
    return sorted(hits), complete

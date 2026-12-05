"""Syntax-only checks. Load trusted grammars before the worker blocks file access."""
try:
    from tree_sitter import Language, Parser
    import tree_sitter_javascript
    import tree_sitter_typescript
except ImportError:
    LANGUAGES = {}
else:
    LANGUAGES = {
        "js": Language(tree_sitter_javascript.language()),
        "ts": Language(tree_sitter_typescript.language_typescript()),
        "tsx": Language(tree_sitter_typescript.language_tsx()),
    }

EXTENSIONS = {".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js",
              ".ts": "ts", ".mts": "ts", ".cts": "ts", ".tsx": "tsx"}
CHECKS = {"JS-01", "DOM-01", "TLS-02"}


def static_string(node):
    return node.type == "string" or (node.type == "template_string" and
            all(child.type != "template_substitution" for child in node.named_children))


def check(node):
    field = node.child_by_field_name
    if node.type in ("call_expression", "new_expression"):
        target = field("function") if node.type == "call_expression" else field("constructor")
        args = field("arguments")
        if not target or not args or args.type != "arguments":
            return None
        if target.type == "member_expression":
            owner = target.child_by_field_name("object")
            if owner.type != "identifier" or owner.text not in (b"window", b"globalThis"):
                return None
            target = target.child_by_field_name("property")
        if target.type in ("identifier", "property_identifier") and target.text in (b"eval", b"Function"):
            if any(not static_string(arg) for arg in args.named_children if arg.type != "comment"):
                return "JS-01"
    elif node.type == "assignment_expression":
        left = field("left")
        if (left.type == "member_expression"
                and left.child_by_field_name("property").text in (b"innerHTML", b"outerHTML")
                and not static_string(field("right"))):
            return "DOM-01"
    elif node.type == "pair" and field("value").type == "false":
        if field("key").text in (b"rejectUnauthorized", b'"rejectUnauthorized"', b"'rejectUnauthorized'"):
            return "TLS-02"
    return None


def inspect_script(language, body, hit):
    if not LANGUAGES:
        return "JavaScript and TypeScript checks need the optional packages in requirements.lock"
    source = body.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    tree = Parser(LANGUAGES[language]).parse(source)
    if tree.root_node.has_error:
        return "Script syntax could not be analysed"
    cursor = tree.walk()
    while True:
        node = cursor.node
        rule = check(node)
        if rule:
            hit(rule, node.start_point.row + 1)
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return None

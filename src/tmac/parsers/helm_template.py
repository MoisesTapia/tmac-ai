"""Built-in evaluator for the subset of Go/Sprig templates used by Helm charts.

Used when the ``helm`` CLI is not available. It follows Go semantics (whitespace
trimming, ``if``/``with``/``range``, ``define``/``include``, variables) and, where it
cannot know a value, errs on the side of analyzing more:

- an ``if`` whose condition is unknown keeps every branch that could be taken;
- an unknown value renders as nothing;
- a block that could not be produced (``include``, ``toYaml``) is listed in
  ``Renderer.unresolved`` so the caller can report the analysis as incomplete.

The chart is untrusted input: iterations, include depth and string sizes are bounded.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List, Optional

import yaml  # type: ignore

_ACTION_RE = re.compile(
    # String literals may contain braces; a body never runs into the next "{{",
    # which keeps matching fast on malformed input.
    r"""\{\{(-(?=\s))?((?:"(?:\\.|[^"\\\n])*"|`[^`]*`|(?!\{\{)[^"`])*?)((?<=\s)-)?\}\}"""
)
_COMMENT_RE = re.compile(r"\{\{(-?)\s*/\*.*?\*/\s*(-?)\}\}", re.DOTALL)
_TOKEN_RE = re.compile(
    r"""\s*(?:(?P<string>"(?:\\.|[^"\\\n])*"|`[^`]*`)
          |(?P<punct>:=|=|\||\(|\)|,)
          |(?P<word>[^\s|(),="`:]+))""",
    re.VERBOSE,
)

_MAX_STEPS = 200_000  # nodes evaluated per template
_MAX_RANGE_ITEMS = 100
_MAX_DEPTH = 20  # include / tpl
_MAX_STRING = 5 * 1024 * 1024


class _Unknown:
    """A value the renderer cannot determine."""

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()


class TemplateLimitError(Exception):
    """The template exceeds the evaluation limits."""


class _Action:
    def __init__(self, body: str) -> None:
        self.body = body
        words = body.split(None, 1)
        self.keyword = words[0] if words else ""
        self.argument = words[1].strip() if len(words) > 1 else ""


class _Block:
    """``if``/``with``/``range``/``define``/``block`` ... ``end``."""

    def __init__(self, keyword: str, argument: str) -> None:
        self.keyword = keyword
        self.argument = argument
        # [condition or None for a plain "else", nodes]
        self.branches: List[list] = [[argument, []]]


def parse(template: str) -> list:
    """Turn a template into a tree of text, actions and blocks."""
    template = _COMMENT_RE.sub(lambda m: "{{" + m[1] + ' "" ' + m[2] + "}}", template)
    root: list = []
    stack: List[_Block] = []

    def current() -> list:
        return stack[-1].branches[-1][1] if stack else root

    position = 0
    trim_left = False
    for match in _ACTION_RE.finditer(template):
        text = template[position:match.start()]
        if trim_left:
            text = text.lstrip()
        if match[1]:
            text = text.rstrip()
        if text:
            current().append(text)
        position, trim_left = match.end(), bool(match[3])

        action = _Action(match[2].strip())
        if action.keyword in ("if", "with", "range", "define", "block"):
            block = _Block(action.keyword, action.argument)
            current().append(block)
            stack.append(block)
        elif action.keyword == "else" and stack:
            words = action.argument.split(None, 1)
            chained = len(words) == 2 and words[0] in ("if", "with")
            stack[-1].branches.append([words[1] if chained else None, []])
        elif action.keyword == "end":
            if stack:
                stack.pop()
        else:
            current().append(action)

    tail = template[position:]
    if trim_left:
        tail = tail.lstrip()
    if tail:
        current().append(tail)
    return root


def collect_defines(nodes: list, defines: Dict[str, list]) -> None:
    """Register every ``{{ define "name" }}`` found in ``nodes``."""
    for node in nodes:
        if isinstance(node, _Block):
            if node.keyword in ("define", "block"):
                name = node.argument.split(None, 1)[0].strip('"`') if node.argument else ""
                if node.keyword == "define" or name not in defines:
                    defines[name] = node.branches[0][1]
            for _, body in node.branches:
                collect_defines(body, defines)


def _truthy(value: Any) -> bool:
    return bool(value)  # Go templates and Python agree on the empty values


def format_value(value: Any) -> str:
    """Text a value renders as (lists as JSON, which is valid single-line YAML)."""
    if value is None or value is UNKNOWN or isinstance(value, dict):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        try:
            return json.dumps(value, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            return ""
    return str(value)


def _bounded(text: str) -> str:
    if len(text) > _MAX_STRING:
        raise TemplateLimitError("rendered value is too large")
    return text


def _to_yaml(value: Any) -> str:
    if value is None:
        return ""
    text = yaml.safe_dump(value, default_flow_style=False, allow_unicode=True, width=2**30)
    return _bounded(text.removesuffix("\n...\n").rstrip("\n"))


def _indent(spaces: Any, value: Any) -> str:
    pad = " " * min(max(int(spaces), 0), 999)
    return _bounded("\n".join(pad + line for line in format_value(value).split("\n")))


def _printf(template: str, *args: Any) -> Any:
    values = iter(args)

    def substitute(match: "re.Match") -> str:
        if match[0] == "%%":
            return "%"
        value = next(values, "")
        return json.dumps(format_value(value)) if match[0] == "%q" else format_value(value)

    if re.search(r"%(?![sdvq%])", template):
        return UNKNOWN
    return _bounded(re.sub(r"%[sdvq%]", substitute, template))


def _kind_is(kind: str, value: Any) -> bool:
    kinds = {bool: "bool", str: "string", int: "int", float: "float64", dict: "map", list: "slice"}
    return kinds.get(type(value), "invalid") == kind


def _compare(operator):
    def compare(a: Any, b: Any) -> Any:
        try:
            return operator(a, b)
        except TypeError:
            return UNKNOWN
    return compare


# Functions whose result is unknown as soon as one argument is. "and", "or",
# "include", "template", "tpl", "toYaml", "required" are handled separately.
_FUNCTIONS = {
    "not": lambda v: not _truthy(v),
    "empty": lambda v: not _truthy(v),
    "eq": lambda first, *rest: any(first == other for other in rest),
    "ne": lambda a, b: a != b,
    "lt": _compare(lambda a, b: a < b),
    "le": _compare(lambda a, b: a <= b),
    "gt": _compare(lambda a, b: a > b),
    "ge": _compare(lambda a, b: a >= b),
    "default": lambda fallback, value=None: value if _truthy(value) else fallback,
    "coalesce": lambda *values: next((v for v in values if _truthy(v)), None),
    "ternary": lambda yes, no, condition: yes if _truthy(condition) else no,
    "quote": lambda v: json.dumps(format_value(v), ensure_ascii=False),
    "squote": lambda v: "'" + format_value(v).replace("'", "''") + "'",
    "toString": format_value,
    "toJson": lambda v: json.dumps(v, ensure_ascii=False, default=str),
    "indent": _indent,
    "nindent": lambda spaces, value: "\n" + _indent(spaces, value),
    "trim": lambda v: format_value(v).strip(),
    "trimSuffix": lambda suffix, v: format_value(v).removesuffix(suffix),
    "trimPrefix": lambda prefix, v: format_value(v).removeprefix(prefix),
    "trunc": lambda n, v: format_value(v)[:n] if n >= 0 else format_value(v)[n:],
    "lower": lambda v: format_value(v).lower(),
    "upper": lambda v: format_value(v).upper(),
    "replace": lambda old, new, v: _bounded(format_value(v).replace(old, new)),
    "contains": lambda part, v: part in format_value(v),
    "hasPrefix": lambda part, v: format_value(v).startswith(part),
    "hasSuffix": lambda part, v: format_value(v).endswith(part),
    "printf": _printf,
    "print": lambda *values: "".join(format_value(v) for v in values),
    "b64enc": lambda v: base64.b64encode(format_value(v).encode()).decode(),
    "int": lambda v: int(v or 0),
    "len": lambda v: len(v or ""),
    "hasKey": lambda mapping, key: isinstance(mapping, dict) and key in mapping,
    "kindIs": _kind_is,
    "list": lambda *values: list(values),
    "dict": lambda *pairs: dict(zip(pairs[::2], pairs[1::2])),
}


class Renderer:
    """Renders templates against one chart context."""

    def __init__(self, root: Dict[str, Any], defines: Optional[Dict[str, list]] = None) -> None:
        self.root = root
        self.defines = defines or {}
        self.unresolved: List[str] = []
        self.skipped = False  # a condition known to be false omitted something
        self._steps = 0
        self._depth = 0
        self._uncertain = 0

    def render(self, template: str) -> str:
        self.unresolved, self.skipped = [], False
        self._steps = self._depth = self._uncertain = 0
        nodes = parse(template)
        local: Dict[str, list] = dict(self.defines)
        collect_defines(nodes, local)
        shared, self.defines = self.defines, local
        try:
            return self._nodes(nodes, self.root, {"$": self.root})
        finally:
            self.defines = shared

    # -- blocks -----------------------------------------------------------

    def _nodes(self, nodes: list, cursor: Any, variables: Dict[str, Any]) -> str:
        out: List[str] = []
        size = 0
        for node in nodes:
            self._steps += 1
            if self._steps > _MAX_STEPS:
                raise TemplateLimitError("too many template steps")
            if isinstance(node, str):
                text = node
            elif isinstance(node, _Block):
                text = self._block(node, cursor, variables)
            else:
                value = self._pipeline(node.body, cursor, variables, output=True)
                text = format_value(value)
            size += len(text)
            if size > _MAX_STRING:
                raise TemplateLimitError("rendered template is too large")
            out.append(text)
        return "".join(out)

    def _block(self, block: _Block, cursor: Any, variables: Dict[str, Any]) -> str:
        if block.keyword == "define":
            return ""
        if block.keyword == "block":
            return self._nodes(block.branches[0][1], cursor, dict(variables))
        if block.keyword == "range":
            return self._range(block, cursor, variables)
        return self._conditional(block, cursor, variables)

    def _conditional(self, block: _Block, cursor: Any, variables: Dict[str, Any]) -> str:
        """``if`` and ``with``: render each branch that can be taken."""
        candidates: List[str] = []
        certain = True
        for condition, body in block.branches:
            scope = dict(variables)
            value = True if condition is None else self._pipeline(condition, cursor, scope)
            if value is not UNKNOWN and not _truthy(value):
                self.skipped = True
                continue
            inner = value if block.keyword == "with" and condition is not None else cursor
            certain = certain and value is not UNKNOWN
            if not certain:
                self._uncertain += 1
            try:
                candidates.append(self._nodes(body, inner, scope))
            finally:
                if not certain:
                    self._uncertain -= 1
            # Assignments ("=") made inside the branch belong to the outer scope.
            variables.update({k: v for k, v in scope.items() if k in variables})
            if value is not UNKNOWN:
                break  # this branch is taken; later ones are not
        candidates = [c for c in candidates if c]
        if len(candidates) < 2:
            return "".join(candidates)
        if not any("\n" in c for c in candidates):
            return candidates[0]  # inline: joining alternatives would break the line
        return "".join(c if c.startswith("\n") else "\n" + c for c in candidates)

    def _range(self, block: _Block, cursor: Any, variables: Dict[str, Any]) -> str:
        expression, body = block.argument, block.branches[0][1]
        names: List[str] = []
        match = re.match(r"^(\$\w*)(?:\s*,\s*(\$\w*))?\s*:?=\s*(.*)$", expression, re.DOTALL)
        if match:
            names, expression = [n for n in match.group(1, 2) if n], match[3]
        value = self._pipeline(expression, cursor, variables)

        if value is UNKNOWN or not isinstance(value, (list, dict, type(None))):
            scope = {**variables, **{name: UNKNOWN for name in names}}
            self._uncertain += 1
            try:
                return self._nodes(body, UNKNOWN, scope)
            finally:
                self._uncertain -= 1
        if not value:
            self.skipped = True
            rest = block.branches[1:]
            return self._nodes(rest[0][1], cursor, dict(variables)) if rest else ""

        items = sorted(value.items(), key=str) if isinstance(value, dict) else list(enumerate(value))
        if len(items) > _MAX_RANGE_ITEMS:
            self.unresolved.append(f"range over more than {_MAX_RANGE_ITEMS} items")
        out: List[str] = []
        size = 0
        for key, item in items[:_MAX_RANGE_ITEMS]:
            scope = dict(variables)
            if len(names) == 2:
                scope[names[0]], scope[names[1]] = key, item
            elif names:
                scope[names[0]] = item
            text = self._nodes(body, item, scope)
            size += len(text)
            if size > _MAX_STRING:
                raise TemplateLimitError("rendered template is too large")
            out.append(text)
            variables.update({k: v for k, v in scope.items() if k in variables})
        return "".join(out)

    # -- expressions ------------------------------------------------------

    def _pipeline(
        self, expression: str, cursor: Any, variables: Dict[str, Any], output: bool = False
    ) -> Any:
        """Evaluate a pipeline, including ``$x := ...`` declarations."""
        tokens = [(m.lastgroup, m[m.lastgroup]) for m in _TOKEN_RE.finditer(expression)]
        target = None
        if len(tokens) > 1 and tokens[0][1].startswith("$") and tokens[1][1] in (":=", "="):
            target, operator, tokens = tokens[0][1], tokens[1][1], tokens[2:]
        value, _ = self._commands(tokens, 0, cursor, variables, output and target is None)
        if target is None:
            return value
        # A reassignment that may not happen leaves the variable undetermined.
        variables[target] = UNKNOWN if operator == "=" and self._uncertain else value
        return "" if output else value

    def _commands(
        self, tokens: list, index: int, cursor: Any, variables: Dict[str, Any], output: bool
    ) -> tuple:
        """Evaluate ``a | b c | d`` from ``index`` up to a closing parenthesis."""
        value: Any = None
        piped = False
        while index < len(tokens) and tokens[index][1] != ")":
            words: List[tuple] = []
            while index < len(tokens) and tokens[index][1] not in ("|", ")"):
                kind, token = tokens[index]
                if token == "(":
                    inner, index = self._commands(tokens, index + 1, cursor, variables, False)
                    words.append(("value", inner))
                elif kind == "word" and self._is_operand(token):
                    words.append(("value", self._operand(token, cursor, variables)))
                elif kind == "string":
                    words.append(("value", self._string(token)))
                else:
                    words.append(("function", token))
                index += 1
            value = self._apply(words, value, piped, cursor, output)
            piped = True
            if index < len(tokens) and tokens[index][1] == "|":
                index += 1
        return value, index

    def _apply(
        self, words: list, previous: Any, piped: bool, cursor: Any, output: bool
    ) -> Any:
        if not words:
            return UNKNOWN
        kind, head = words[0]
        if kind == "value":
            return head
        # Argument-less "dict" / "list" are common fallbacks: "default dict .Values.x".
        empty = {"dict": {}, "list": []}
        args = [w[1] if w[0] == "value" else empty.get(w[1], UNKNOWN) for w in words[1:]]
        if piped:
            args.append(previous)

        if head in ("include", "template"):
            return self._include(args)
        if head == "toYaml":
            if not args or args[-1] is UNKNOWN or args[-1] is self.root:
                self.unresolved.append("toYaml")
                return UNKNOWN
            return _to_yaml(args[-1])
        if head == "tpl":
            return self._tpl(args)
        if head == "required":
            return args[-1] if args else UNKNOWN
        if head in ("and", "or"):
            decisive = head == "or"  # one such operand settles the result
            for arg in args:
                if arg is not UNKNOWN and _truthy(arg) is decisive:
                    return arg
            return UNKNOWN if any(a is UNKNOWN for a in args) or not args else args[-1]

        function = _FUNCTIONS.get(head)
        if function is None:
            # When rendering text, an unsupported filter leaves its input as is.
            return previous if output and piped else UNKNOWN
        if any(a is UNKNOWN for a in args):
            return UNKNOWN
        try:
            return function(*args)
        except (TypeError, ValueError, OverflowError):
            return UNKNOWN

    def _include(self, args: list) -> Any:
        name = args[0] if args else UNKNOWN
        body = self.defines.get(name) if isinstance(name, str) else None
        if body is None or self._depth >= _MAX_DEPTH:
            self.unresolved.append(f"include {name}")
            return UNKNOWN
        context = args[1] if len(args) > 1 else None
        self._depth += 1
        try:
            return self._nodes(body, context, {"$": context})
        finally:
            self._depth -= 1

    def _tpl(self, args: list) -> Any:
        if len(args) < 2 or not isinstance(args[0], str) or self._depth >= _MAX_DEPTH:
            return UNKNOWN
        self._depth += 1
        try:
            return self._nodes(parse(args[0]), args[1], {"$": args[1]})
        finally:
            self._depth -= 1

    @staticmethod
    def _is_operand(token: str) -> bool:
        return token[0] in ".$" or token in ("true", "false", "nil") or bool(
            re.fullmatch(r"-?\d+(\.\d+)?", token)
        )

    @staticmethod
    def _string(token: str) -> str:
        if token[0] == "`":
            return token[1:-1]
        try:
            return json.loads(token)
        except ValueError:
            return token[1:-1]

    def _operand(self, token: str, cursor: Any, variables: Dict[str, Any]) -> Any:
        if token in ("true", "false"):
            return token == "true"
        if token == "nil":
            return None
        if token[0] not in ".$":
            return float(token) if "." in token else int(token)

        if token[0] == "$":
            name, _, path = token.partition(".")
            value = variables.get(name, UNKNOWN)
        else:
            value, path = cursor, token[1:]
            first = path.split(".", 1)[0]
            # ".Values" inside "with"/"range" is not valid Helm; resolve it anyway.
            if first in ("Values", "Release", "Chart") and not (
                isinstance(cursor, dict) and first in cursor
            ):
                value = self.root
        for part in filter(None, path.split(".")):
            if isinstance(value, dict):
                # Release/Chart hold what is known; other keys there are unknown.
                missing = UNKNOWN if value.get("__closed__") is False else None
                value = value.get(part, missing)
            elif value is UNKNOWN:
                break
            else:
                value = None
        return value

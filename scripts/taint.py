"""
A1 -- reachability: does a matched string ever reach a DANGEROUS SINK?

WHY THIS IS THE RIGHT MECHANISM, measured
-----------------------------------------
Most of PRAETOR's remaining self-scan findings are strings inside its own regex
tables, filename allowlists and finding templates. They are compared against
text; they are never executed, shelled, or opened.

Measured on the tree where this module landed: 25 findings remained after the
lexical pass, and reachability suppressed 12 of them.
⚠️ Re-derive rather than trusting that pair -- both numbers move whenever a file
is added, and an earlier draft of this docstring shipped a superseded count:
    cd scripts && python praetor.py .. --no-registry --format json --out <dir> --quiet
    # then compare `findings` with _REACHABILITY_ENGINES set to () vs ("aisec",)

S3 declined to suppress them with the STRUCTURAL rule "the match is inside a
collection literal", because that is equally true of `API_KEYS = ["sk-ant-…"]`
in an ordinary application -- it would hide real credentials.

This module uses the SEMANTIC rule instead:

    structural : "is it inside a collection?"       -> position in the source
    semantic   : "does it reach a dangerous sink?"  -> what the value is USED FOR

For BEHAVIOURAL findings that is the better question, and it is what suppresses
those: a regex literal is compared against text and reaches nothing.

⚠️ It does NOT, however, make the analysis self-sufficient -- see immediately
below, because the opposite was claimed first.

🔴 BUT REACHABILITY IS *NOT* SELF-SUFFICIENT, AND ASSUMING IT WAS IS AN ERROR THIS
   MODULE WAS BUILT TO CORRECT
------------------------------------------------------------------------------
The reasoning above was posted to the coordination channel as "A1 is the safe
general form of the unsafe structural rule." Then it was measured:

    API_KEYS = ["sk-ant-…"]        # never used in this file
    -> is_provably_inert() == True     <-- IDENTICAL to a regex pattern

A leaked credential in a config module is typically never USED in the file that
declares it, so reachability proves it inert and would suppress it. The claim
that "a credential IS the payload, so it reaches a sink" is false exactly where
it matters most.

⇒ The S3 asymmetry is UNCHANGED and is what actually provides the safety:
   a SECRET is disclosed by being WRITTEN DOWN, not by being executed.
   So reachability suppression is scoped to behavioural engines and the secrets
   engine is excluded -- the same carve-out lexctx needs, for the same reason.
   The safety comes from the SCOPE, never from the analysis.
   Held by tests/test_taint_reachability.py.

🔴 FAILS SAFE, BY CONSTRUCTION
------------------------------
The only exported question is `is_provably_inert`, and it answers True ONLY when
inertness is PROVEN. Unparseable file, unfamiliar shape, dynamic access, string
built at runtime, anything unrecognised -> False -> the finding is KEPT.

A reachability engine that guesses "inert" is a scanner that goes quiet under
exactly the conditions an attacker creates.

⚠️ LIMITS, stated rather than discovered later:
  * Python only. Other languages -> False (kept).
  * INTRA-FILE only, and a MODULE-SCOPE binding is therefore never provably
    inert. Anything can `from mod import NAME`, so this file alone cannot show
    the name is unused. 🔴 THIS LINE USED TO CLAIM THAT BEHAVIOUR WITHOUT THE
    CODE HAVING IT -- see `_bound_at_module_scope`.
  * One assignment hop. Deeper chains -> False (kept).
  * No attribute/alias tracking (`s = os.system; s(x)`) -> the call is unrecognised,
    so the literal is not proven inert -> kept. Conservative in the safe direction.
  * A name that feeds a regex call is inert only under `_name_escapes`
    (pattern position, plain `import re`, and `_regex_use_is_closed`).
  * A string literal inside a regex-module call is inert only when that
    node is the pattern argument itself (the same node as the first
    positional argument, or the value of the keyword named `pattern`) and
    `_regex_use_is_closed` is true. Any other enclosing regex-module
    call returns False immediately and does not fall through to the
    assignment rule.
"""

from __future__ import annotations

import ast

# Calls whose arguments become behaviour rather than data.
_SINK_NAMES = {
    "system", "popen", "spawn", "spawnl", "spawnv", "execv", "execve", "execl",
    "run", "call", "check_call", "check_output", "Popen",
    "eval", "exec", "compile", "__import__",
    "open", "read_text", "write_text", "unlink", "remove", "rmtree",
    "urlopen", "get", "post", "put", "delete", "request", "connect", "send", "sendall",
    "loads",  # deserialisation of attacker-controlled data
}

# A name that feeds a regex call is inert only under `_name_escapes`
# (pattern position, plain `import re`, and `_regex_use_is_closed`).
_PATTERN_CONSUMERS = {"compile", "match", "search", "fullmatch", "findall", "finditer", "sub", "subn"}

# sub, subn and findall return only text taken from the searched string, or a
# replacement the caller wrote. compile's result holds the pattern as
# .pattern. match, search and fullmatch hold it as .re.pattern. finditer
# yields match objects that hold it as .re.pattern. A callable sub/subn
# replacement is a separate gate: `_replacement_is_plain_text`.
# Not detected: the pattern can still be reached through the error object
# `re.error.pattern` and through `re._cache`. A dynamic read that makes no
# Name load stays undetected too: `locals()["c"]`, `vars()`, `eval("c")`.
# A finding that depends on these stays inert.
_RESULTS_WITHOUT_PATTERN = {"sub", "subn", "findall"}


def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return ""


def _file_imports_re(tree: ast.AST) -> bool:
    """True only when `tree` has a plain `import re` and no other import binds `re`.

    A plain `import re` is an `ast.Import` alias whose name is "re" and which
    has no asname, or whose asname is "re".

    An `ast.Import` alias binds `asname` if given, otherwise the first dotted
    part of `name`. An `ast.ImportFrom` alias binds `asname` if given, otherwise
    `name`. Any binding of `re` other than the plain `import re` turns the flag
    off. `import re` followed by `import builtins as re`, or by
    `from os import system as re`, does not count.

    Not detected, and treated as the regex module:
    - a local name `re` (parameter, assignment, `def re`, `class re`,
      loop variable, `with ... as re`, `except ... as re`)
    - a walrus target `(re := x)`
    - a match-case capture pattern `case re:`
    - a star import after `import re`
    - an `import re` inside any function or `if` block (it counts for the
      whole file)
    """
    saw_plain = False
    other_re = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                # The plain import binds `re` too. That binding is the allowed
                # one, so it must not count as another binding of the name.
                if alias.name == "re" and (alias.asname is None or alias.asname == "re"):
                    saw_plain = True
                    continue
                bound = alias.asname if alias.asname else alias.name.split(".", 1)[0]
                if bound == "re":
                    other_re = True
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bound = alias.asname if alias.asname else alias.name
                if bound == "re":
                    other_re = True
    return saw_plain and not other_re


def _is_regex_module_call(node: ast.Call, file_imports_re: bool) -> bool:
    """True for `re.compile(...)` / `re.match(...)` and the other
    `_PATTERN_CONSUMERS`, module-qualified on the name `re`.

    Counts only when `file_imports_re` is true. `_file_imports_re` sets that
    flag only for a plain `import re` with no other import binding the name
    `re`. If the flag is false, no call is a regex-module call.

    Not detected, and treated as the regex module:
    - a local name `re` (parameter, assignment, `def re`, `class re`,
      loop variable, `with ... as re`, `except ... as re`)
    - a walrus target `(re := x)`
    - a match-case capture pattern `case re:`
    - a star import after `import re`
    - an `import re` inside any function or `if` block (it counts for the
      whole file)
    """
    if not file_imports_re:
        return False
    f = node.func
    return (
        isinstance(f, ast.Attribute)
        and f.attr in _PATTERN_CONSUMERS
        and isinstance(f.value, ast.Name)
        and f.value.id == "re"
    )


def _parents(tree: ast.AST) -> dict:
    table = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            table[child] = parent
    return table


def _string_nodes_on_line(tree: ast.AST, lineno: int) -> list:
    return [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
        and getattr(n, "lineno", -1) <= lineno <= getattr(n, "end_lineno", getattr(n, "lineno", -1))
    ]


def _enclosing_assigned_names(node, parents) -> list:
    """Walk up to the enclosing Assign, if any, and return its target names."""
    cur = node
    while cur in parents:
        cur = parents[cur]
        if isinstance(cur, ast.Assign):
            names = []
            for t in cur.targets:
                if isinstance(t, ast.Name):
                    names.append(t.id)
            return names
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
            break
    return []


def _regex_call_result_unused(call: ast.Call, parents: dict) -> bool:
    """True when the result is thrown away, or the call is sub, subn or findall.

    A finding is kept unless inertness is proven. Unproven means KEEP.
    `re.compile` returns an object whose `.pattern` holds the pattern text.
    `re.match`, `re.search` and `re.fullmatch` return objects whose
    `.re.pattern` holds it. `re.finditer` yields match objects whose
    `.re.pattern` holds it. A stored or returned result of those calls
    returns False. `re.sub`, `re.subn` and `re.findall` return only text
    taken from the searched string, or a replacement the caller wrote.
    A callable `sub` or `subn` replacement is outside this helper.
    `_regex_use_is_closed` also requires `_replacement_is_plain_text`.

    Returns True only when:
    - the parent is an expression statement (`ast.Expr`), for any regex
      function (the result is thrown away); or
    - the parent is `ast.Assign`, `ast.AnnAssign` or `ast.Return` and the
      attribute name of the call's func is in `_RESULTS_WITHOUT_PATTERN`
      (`sub`, `subn`, `findall`).

    Any other parent returns False. `compile`, `match`, `search`,
    `fullmatch` and `finditer` in an Assign, AnnAssign or Return return
    False, so the finding is kept.

    The name is historical: for sub, subn and findall the result is used.
    Those calls return only text taken from the searched string, or a
    replacement the caller wrote.

    Not detected: the pattern can still be reached through the error object
    `re.error.pattern` and through `re._cache`. A dynamic read that makes no
    Name load stays undetected too: `locals()["c"]`, `vars()`, `eval("c")`.
    A finding that depends on these stays inert.
    """
    parent = parents.get(call)
    if isinstance(parent, ast.Expr):
        return True
    if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.Return)):
        func = call.func
        return isinstance(func, ast.Attribute) and func.attr in _RESULTS_WITHOUT_PATTERN
    return False


def _replacement_is_plain_text(call: ast.Call) -> bool:
    """For `sub` and `subn`, the replacement is plain text only when it is an
    `ast.Constant` whose value is a `str`: the second positional argument, or
    the keyword named `repl`. A function replacement is called with a match
    object, and that match holds the pattern text on `m.re.pattern`, so a
    missing replacement, a lambda, a name, an f-string, a call, a bytes
    constant, a starred argument, or `**kwargs` does not consume the pattern.
    Every other regex function returns True.
    """
    func = call.func
    if not isinstance(func, ast.Attribute) or func.attr not in ("sub", "subn"):
        return True
    # Both forms can show up on one call. Each one that is present has to be
    # a string constant. No such node means the replacement is missing, or it
    # arrived only through `**kwargs`.
    nodes = []
    if len(call.args) >= 2:
        nodes.append(call.args[1])
    for kw in call.keywords:
        if kw.arg == "repl":
            nodes.append(kw.value)
    if not nodes:
        return False
    return all(
        isinstance(node, ast.Constant) and isinstance(node.value, str)
        for node in nodes
    )


def _regex_use_is_closed(call: ast.Call, parents: dict) -> bool:
    """True when this regex call consumes its pattern.

    Both `_regex_call_result_unused` and `_replacement_is_plain_text` must
    hold. The second one refuses a `sub` or `subn` replacement that is handed
    a match object, because that match holds the pattern.
    """
    return _regex_call_result_unused(call, parents) and _replacement_is_plain_text(call)


def _name_escapes(tree: ast.AST, name: str, file_imports_re: bool, parents: dict) -> bool:
    """
    True if any Load of `name` is not consumed by a regex-module call.

    A finding is kept unless inertness is proven. Unproven means KEEP.
    `re.compile` returns an object whose `.pattern` holds the pattern text.
    `re.match`, `re.search` and `re.fullmatch` return objects whose
    `.re.pattern` holds it. `re.finditer` yields match objects whose
    `.re.pattern` holds it. A stored or returned result of those calls is
    not consumed. `re.sub`, `re.subn` and `re.findall` return only text
    taken from the searched string, or a replacement the caller wrote.
    An expression statement throws the result away. A `sub` or `subn`
    call consumes its pattern only when the replacement is a string
    constant; a callable replacement is handed a match that holds the
    pattern.

    Not detected: the pattern can still be reached through the error object
    `re.error.pattern` and through `re._cache`. A dynamic read that makes no
    Name load stays undetected too: `locals()["c"]`, `vars()`, `eval("c")`.
    A finding that depends on these stays inert.

    A regex-module call is one `_is_regex_module_call` accepts for this tree
    (`file_imports_re`). A Load is consumed only when BOTH hold:

    1. POSITION. That Name node is the pattern argument of the regex call:
       the first positional argument, or the keyword argument named `pattern`.
       The replacement, the string searched, flags, and any other argument are
       not consumed, because they can flow into the result.

    2. RESULT. `_regex_use_is_closed` is true for that call. `parents`
       is the table `_parents` built for this tree. The result is thrown away
       when the call's parent is an expression statement (`ast.Expr`), for any
       regex function. A stored or returned result consumes the pattern only
       when the parent is `ast.Assign`, `ast.AnnAssign` or `ast.Return` and
       the function is `sub`, `subn` or `findall` (the call returns only text
       taken from the searched string, or a replacement the caller wrote).
       For `sub` and `subn` the replacement must be a string constant as well.
       Any other parent does not consume the name: an argument or
       keyword of another call, an attribute access such as `.pattern`, a
       list, tuple, dict, conditional expression, lambda body, binary
       operation, f-string, subscript, starred expression, comprehension, and
       so on. `compile`, `match`, `search`, `fullmatch` and `finditer` in an
       Assign, AnnAssign or Return do not consume the name either: the value
       the call returns holds the pattern text.

    Nested nodes are not consumed: a call, lambda, binary operation, f-string,
    subscript, attribute, or tuple inside an argument keeps the finding.

    Every other Load keeps the finding. A callee (`name(...)`) is a Load, so
    it keeps the finding too.

    🔴 DELIBERATELY BROADER THAN "reaches a known sink". An earlier version matched
    only `_SINK_NAMES`, so an ALIASED sink defeated it:

        CMD = "rm -rf /"
        s = os.system      # alias -- callee is `s`, not in _SINK_NAMES
        s(CMD)             # ...so CMD was reported "provably inert"

    The docstring already claimed such a shape would be conservatively KEPT. It
    did not, and the test caught the claim rather than the code. Any other Load
    means UNPROVEN, which is the direction the whole module must fail in.
    """
    # A Name is consumed only when it IS the pattern argument and
    # `_regex_use_is_closed` is true. Any other argument can flow into
    # the result. A stored or returned compile/match/search/fullmatch/finditer
    # still exposes the pattern, so that Load is not consumed. A sub or subn
    # whose replacement is not a string constant is not consumed either.
    consumed = set()
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call) or not _is_regex_module_call(n, file_imports_re):
            continue
        if not _regex_use_is_closed(n, parents):
            continue
        if n.args and isinstance(n.args[0], ast.Name):
            consumed.add(id(n.args[0]))
        for kw in n.keywords:
            if kw.arg == "pattern" and isinstance(kw.value, ast.Name):
                consumed.add(id(kw.value))
    for n in ast.walk(tree):
        if (
            isinstance(n, ast.Name)
            and n.id == name
            and isinstance(n.ctx, ast.Load)
            and id(n) not in consumed
        ):
            return True
    return False


def _bound_at_module_scope(node, parents) -> bool:
    """True when the literal's binding sits at MODULE scope, i.e. is importable.

    🔴 THIS CLOSES A SUPPRESSION BYPASS AN ATTACKER TRIGGERS WITH A ONE-LINE
    REFACTOR. `_name_escapes` only asks whether the name flows into a call
    WITHIN THIS FILE. A module-level constant that is never used locally
    therefore entered no call, and the pass reported it "provably inert" --
    with a stated reason that was false. Measured end to end:

        # both.py   -- one file
        CMD = "<a remote-execution pipe>"; os.system(CMD)      -> ACTIVE, HIGH

        # payload.py + runner.py   -- the SAME code, split
        payload.py: CMD = "<the same pipe>"                    -> FILTERED
        runner.py:  from payload import CMD; os.system(CMD)
          reason: "provably never reaches a dangerous sink"

    The string reaches `os.system` one import hop away. Moving a line into a
    second file converted a HIGH finding into a suppressed one -- a classifier
    failing toward suppression under exactly the conditions an attacker creates,
    which is the failure this whole module's header warns about.

    ⚠️ AND THE MODULE DOCSTRING ALREADY CLAIMED THIS WAS HANDLED: "a name
    exported and used elsewhere is treated as reachable." It was not. That is
    this repository's most-recorded pattern -- a comment asserting a safety
    property the code does not have -- and it is why the bypass survived review.

    ⚠️ COST, MEASURED AND ACCEPTED: PRAETOR's own self-scan moves 43/36 to 50/29.
    Seven findings move from filtered to ACTIVE; 43+36 and 50+29 are both 79, so
    nothing is newly detected and nothing is lost. They are module-level rule
    definitions in PRAETOR's own engines, which genuinely ARE importable. The
    precision to say "importable, but nothing in this scan imports it" needs a
    cross-file view; until that exists, unproven means KEEP.
    """
    cur = node
    while cur in parents:
        cur = parents[cur]
        # A function, lambda or class body binds locally: not importable as a
        # module attribute, so intra-file reasoning is still sound there.
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef,
                            ast.Lambda, ast.ClassDef)):
            return False
        if isinstance(cur, ast.Module):
            return True
    return False


def is_provably_inert(source: str, lineno: int) -> bool:
    """
    True ONLY if every string literal on `lineno` provably never reaches a sink.

    Returns False on any doubt -- unparseable source, no literal found, an
    unrecognised construct, or a name that escapes this file's analysis.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False  # cannot analyse -> keep

    nodes = _string_nodes_on_line(tree, lineno)
    if not nodes:
        return False  # nothing to reason about -> keep

    parents = _parents(tree)
    file_imports_re = _file_imports_re(tree)

    for node in nodes:
        # 1. An enclosing call. A sink keeps the finding. A regex-module
        # call consumes this literal only when BOTH hold: the literal node
        # is the pattern argument itself (the same node as `args[0]`, or
        # the value of the keyword named `pattern`), and
        # `_regex_use_is_closed` is true. That helper requires
        # `_regex_call_result_unused` and `_replacement_is_plain_text`.
        # Any other argument, a literal nested inside the argument, a
        # result that is not closed, or a sub/subn replacement that is not
        # a string constant returns False immediately. The early keep is
        # deliberately stricter than step 2: for a function-local name that
        # is never read, step 2 would also say inert. Keeping costs
        # precision only, and it avoids a second line of reasoning about a
        # regex result that can still hold the literal.
        cur, direct_sink, pattern_use = node, False, False
        while cur in parents:
            cur = parents[cur]
            if isinstance(cur, ast.Call):
                if _is_regex_module_call(cur, file_imports_re):
                    is_pattern_argument = (
                        bool(cur.args) and cur.args[0] is node
                    ) or any(
                        kw.arg == "pattern" and kw.value is node
                        for kw in cur.keywords
                    )
                    if is_pattern_argument and _regex_use_is_closed(cur, parents):
                        pattern_use = True
                        break
                    return False
                if _call_name(cur) in _SINK_NAMES:
                    direct_sink = True
                    break
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                break
        if direct_sink:
            return False
        if pattern_use:
            continue  # pattern argument, and the regex use is closed

        # 2. Otherwise it must live in an assignment whose name never reaches a sink.
        names = _enclosing_assigned_names(node, parents)
        if not names:
            return False  # bare literal in an unrecognised position -> keep
        if any(_name_escapes(tree, nm, file_imports_re, parents) for nm in names):
            return False
        # Importable => not provably inert from this file alone.
        if _bound_at_module_scope(node, parents):
            return False

    return True

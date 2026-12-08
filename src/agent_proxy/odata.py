"""Bound OData expansions to the relationship trees used by each crawl operation."""

import re

from agent_proxy.models import Rejection


def split_clauses(value: str, separator: str) -> list[str]:
    clauses, start, depth = [], 0, 0
    for index, char in enumerate(value):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if not 0 <= depth <= 4:
            raise ValueError("expansion depth")
        if char == separator and depth == 0:
            clauses.append(value[start:index].strip())
            start = index + 1
    clauses.append(value[start:].strip())
    if depth or not all(clauses):
        raise ValueError("expansion syntax")
    return clauses


def validate_expansions(value: str, relationships: tuple[str, ...]) -> None:
    allowed = {path.lower() for path in relationships}

    def visit(clause: str, parent: str = "") -> None:
        for expression in split_clauses(clause, ","):
            match = re.fullmatch(r"([A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*)(?:\((.*)\))?", expression)
            if match is None:
                raise ValueError("expansion syntax")
            path = parent + match[1].lower()
            if path not in allowed:
                raise ValueError("expansion relationship")
            if match[2] is None:
                continue
            seen = set()
            for option in split_clauses(match[2], ";"):
                name, _, argument = option.partition("=")
                if name in seen:
                    raise ValueError("duplicate expansion option")
                seen.add(name)
                if name == "$expand":
                    visit(argument, path + "/")
                elif name != "$select" or not re.fullmatch(
                    r"[A-Za-z0-9_]+(?:,[A-Za-z0-9_]+)*", argument
                ):
                    raise ValueError("expansion option")

    try:
        visit(value)
    except (ValueError, RecursionError):
        raise Rejection("query_denied") from None

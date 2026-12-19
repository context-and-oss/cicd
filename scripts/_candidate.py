"""Common input checks for the hosted release guard and offline rehearsal."""

import re


def valid_sha(value):
    """Require a full commit ID. Git also uses an all-zero ID for an absent ref."""
    return isinstance(value, str) and value != "0" * 40 and re.fullmatch("[0-9a-f]{40}", value) is not None


def unique_object(items):
    """Reject ambiguous JSON without printing any field from a private input."""
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result

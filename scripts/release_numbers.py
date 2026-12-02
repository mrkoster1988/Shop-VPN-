"""Numeric Shop releases, including tags issued before three-part versions."""
import re

COMPONENT = r'(?:0|[1-9][0-9]{0,5})'
NUMBER = rf'{COMPONENT}\.(?:[0-9]{{3}}|{COMPONENT}\.{COMPONENT})'
TAG = re.compile('v' + NUMBER)


def version_key(tag):
    if not isinstance(tag, str) or not TAG.fullmatch(tag):
        return None
    numbers = tuple(map(int, tag[1:].split('.')))
    if len(numbers) == 2:
        major, sequence = numbers
        return major, 0, sequence
    return numbers


def display_version(tag):
    value = version_key(tag)
    if value is None:
        raise ValueError('invalid_version')
    return '.'.join(map(str, value))

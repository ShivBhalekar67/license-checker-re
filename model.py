
#!/usr/bin/env python3
"""Command-line model of the license-checking binary."""

import sys

from keygen import derive_code, parse_strtoul


def _parse_code(text):
    try:
        value = parse_strtoul(text)
    except (ValueError, TypeError, OverflowError):
        return None

    if isinstance(value, tuple):
        if not value:
            return None

        parsed = value[0]

        if len(value) > 1:
            tail = value[1]
            if isinstance(tail, bool):
                if not tail:
                    return None
            elif isinstance(tail, str):
                if tail != "":
                    return None
            elif isinstance(tail, int):
                if tail != len(text):
                    return None

        value = parsed

    if value is None or isinstance(value, bool):
        return None

    try:
        value = int(value)
    except (ValueError, TypeError, OverflowError):
        return None

    if value < 0:
        return None

    return value


def run(argv):
    if len(argv) != 3:
        return 1, f"usage: {argv[0]} <username> <TYPE-HEXCODE>"

    name = argv[1]
    key = argv[2]

    if len(name.encode("utf-8")) > 31:
        return 1, "username too long"

    dash_index = key.find("-")
    if dash_index == -1:
        return 1, "invalid key format"

    type_text = key[:dash_index]
    type_map = {"FREE": 0, "PRO": 1, "ADMIN": 2}

    if type_text not in type_map:
        return 1, "unknown license type"

    license_type = type_map[type_text]
    code_text = key[dash_index + 1:]
    code = _parse_code(code_text)

    if code is None or code > 0xFFFF:
        return 1, "invalid code"

    expected = derive_code(name, license_type)

    if (int(expected) & 0xFFFF) != code:
        return 1, "invalid license"

    messages = {
        0: "FREE features unlocked",
        1: "PRO features unlocked",
        2: "ADMIN features unlocked",
    }

    return 0, messages[license_type]


def main():
    status, message = run(sys.argv)
    print(message)
    return status


if __name__ == "__main__":
    raise SystemExit(main())

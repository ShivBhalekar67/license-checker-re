
import sys
import re

CONSTANT = 0xD2A6
ULONG_MAX = 0xFFFFFFFF

LICENSE_TYPES = {
    "FREE": 0,
    "PRO": 1,
    "ADMIN": 2
}

# Hand predictions for username "A":
# Loop value = 0x5EA5
# FREE:  0x5EA5 ^ 0x1111 = 0x4FB4
# PRO:   0x5EA5 ^ 0x2222 = 0x7C87
# ADMIN: (0x5EA5 + 0x3333) & 0xFFFF = 0x91D8


def derive_code(name, license_type):
    v = 0

    for char in name:
        v ^= ord(char)
        v ^= CONSTANT
        v *= 597
        v >>= 5
        v &= 0xFFFF

    if license_type == 0:
        v ^= 0x1111
    elif license_type == 1:
        v ^= 0x2222
    elif license_type == 2:
        v = (v + 0x3333) & 0xFFFF

    return v


def generate_key(name, license_name):
    if license_name not in LICENSE_TYPES:
        raise ValueError("unknown license type")

    code = derive_code(name, LICENSE_TYPES[license_name])
    return f"{license_name}-{code:04X}"


def parse_strtoul(hexcode):
    """Model Windows 32-bit strtoul(hexcode, &end, 16)."""

    match = re.fullmatch(
        r'[ \t\n\v\f\r]*([+-]?)(?:0[xX])?([0-9a-fA-F]+)',
        hexcode,
        flags=re.ASCII
    )

    if not match:
        raise ValueError("invalid code")

    sign, digits = match.groups()
    magnitude = int(digits, 16)

    # strtoul returns ULONG_MAX on overflow,
    # regardless of whether the sign is positive or negative.
    if magnitude > ULONG_MAX:
        return ULONG_MAX

    if sign == "-":
        magnitude = (-magnitude) & ULONG_MAX

    return magnitude


def validate_key(name, key):
    """Validate a complete TYPE-HEXCODE key."""

    if "-" not in key:
        print("invalid key format", file=sys.stderr)
        return 1

    license_name, hexcode = key.split("-", 1)

    if license_name not in LICENSE_TYPES:
        print("unknown license type", file=sys.stderr)
        return 1

    try:
        supplied_code = parse_strtoul(hexcode)
    except ValueError:
        print("invalid code", file=sys.stderr)
        return 1

    if supplied_code > 0xFFFF:
        print("invalid code", file=sys.stderr)
        return 1

    expected = derive_code(name, LICENSE_TYPES[license_name])

    if supplied_code == expected:
        print(f"{license_name} features unlocked")
        return 0

    print("invalid license")
    return 1


def main():
    if len(sys.argv) != 3:
        print(
            f"usage: {sys.argv[0]} <username> <TYPE-HEXCODE | TYPE>",
            file=sys.stderr
        )
        return 1

    name = sys.argv[1]
    argument = sys.argv[2]

    if len(name) > 31:
        print("username too long", file=sys.stderr)
        return 1

    try:
        name.encode("ascii")
    except UnicodeEncodeError:
        print("username must contain ASCII characters", file=sys.stderr)
        return 1

    # Generation mode
    if argument in LICENSE_TYPES:
        print(generate_key(name, argument))
        return 0

    # Validation mode
    return validate_key(name, argument)


if __name__ == "__main__":
    sys.exit(main())

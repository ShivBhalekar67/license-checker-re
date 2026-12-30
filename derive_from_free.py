
import sys

def generate_licenses(free_key):
    if not free_key.startswith("FREE-"):
        raise ValueError("Expected a FREE-XXXX key")

    free_code = int(free_key.split("-", 1)[1], 16)

    if free_code > 0xFFFF:
        raise ValueError("Invalid FREE code")

    pro_code = free_code ^ 0x3333
    admin_code = ((free_code ^ 0x1111) + 0x3333) & 0xFFFF

    return {
        "FREE": free_code,
        "PRO": pro_code,
        "ADMIN": admin_code
    }


def main():
    if len(sys.argv) != 2:
        print(f"Usage: python {sys.argv[0]} FREE-XXXX")
        return 1

    try:
        licenses = generate_licenses(sys.argv[1])

        for license_type, code in licenses.items():
            print(f"{license_type}-{code:04X}")

    except ValueError as e:
        print(e)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())

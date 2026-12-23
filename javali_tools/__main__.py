"""Allow ``python -m javali_tools`` to invoke the command dispatcher."""

from .cli import main


if __name__ == "__main__":
    raise SystemExit(main())

"""Lets `python -m gva` start the command line interface."""


def run() -> None:
    # Imported here so the package stays importable before the CLI module exists.
    from gva.interfaces.cli.app import main

    main()


if __name__ == "__main__":
    run()

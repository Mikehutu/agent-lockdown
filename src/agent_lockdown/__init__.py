"""Read-only security audit for a host and the AI coding agents running on it."""

__version__ = "0.6.0"
__all__ = ["__version__", "main"]


def __getattr__(name: str):
    if name == "main":
        from .cli import main

        return main
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

import os

EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(__file__)), "examples")


def load(name: str) -> str:
    with open(os.path.join(EXAMPLES, name), "r", encoding="utf-8") as fh:
        return fh.read()

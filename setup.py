"""Build-time only. Everything else about the package is declared in pyproject.toml.

The README links to files in this repository by relative path, which GitHub resolves and the
PyPI project page cannot. This rewrites those links to absolute URLs for the package description.
"""
import re
from pathlib import Path

from setuptools import setup

PAGE = "https://github.com/kademoslabs/tsumikai/blob/main/"
FILE = "https://raw.githubusercontent.com/kademoslabs/tsumikai/main/"
RELATIVE = r"(?!https?://|#|mailto:)"


def long_description() -> str:
    text = Path(__file__).with_name("README.md").read_text(encoding="utf-8")
    text = re.sub(rf'\b(src|srcset)="{RELATIVE}', rf'\1="{FILE}', text)
    text = re.sub(rf"!\[([^\]]*)\]\({RELATIVE}", rf"![\1]({FILE}", text)
    text = re.sub(rf'\bhref="{RELATIVE}', f'href="{PAGE}', text)
    return re.sub(rf"(?<!!)\[([^\]]+)\]\({RELATIVE}", rf"[\1]({PAGE}", text)


setup(long_description=long_description(), long_description_content_type="text/markdown")

"""Single source of truth for the package version.

pyproject.toml reads this via [tool.setuptools.dynamic], governor/__init__.py
re-exports it, and the release workflow greps it. Keeping the version in one
leaf module (no imports, only a literal) means the build artifact, the git tag
check and governor.__version__ can never drift apart again.
"""
__version__ = "0.4.0"

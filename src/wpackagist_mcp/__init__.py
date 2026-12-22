"""MCP server for WordPress plugin/theme versions on wpackagist.org and wp-packages.org."""

try:
    from importlib.metadata import PackageNotFoundError, version as _version

    __version__ = _version("wpackagist-mcp")
except Exception:  # running from a source checkout without installing
    __version__ = "0.0.0+local"

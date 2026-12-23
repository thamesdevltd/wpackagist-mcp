# wpackagist-mcp

> mcp-name: io.github.thamesdevltd/wpackagist-mcp

[![PyPI](https://img.shields.io/pypi/v/wpackagist-mcp?label=pypi&cacheSeconds=3600)](https://pypi.org/project/wpackagist-mcp/) [![CI](https://github.com/thamesdevltd/wpackagist-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/thamesdevltd/wpackagist-mcp/actions/workflows/ci.yml)

An [MCP](https://modelcontextprotocol.io) server that lets AI assistants (Claude Code, Claude Desktop, Cursor and others) look up **WordPress plugin and theme versions for Composer projects**, such as [Roots Bedrock](https://roots.io/bedrock/) sites.

It supports both WordPress Composer registries:

| Registry | Package names | Data source |
|---|---|---|
| [WPackagist](https://wpackagist.org) (`registry: "wpackagist"`, default) | `wpackagist-plugin/*`, `wpackagist-theme/*` | WordPress.org Plugin/Theme API, which WPackagist mirrors |
| [WP Packages](https://wp-packages.org) (`registry: "wp-packages"`) | `wp-plugin/*`, `wp-theme/*` | wp-packages.org Composer v2 metadata (`/p2/wp-plugin/<slug>.json`) |

A full package name such as `wp-plugin/akismet` selects its registry automatically. `wpackagist_parse_composer_json` checks dependencies from both registries in one pass.

No API keys are needed.

---

## Installation

Requires [uv](https://docs.astral.sh/uv/) (or Python 3.10+ and pip).

### Claude Code

```bash
claude mcp add wpackagist -- uvx wpackagist-mcp
```

Or add it to a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "wpackagist": {
      "type": "stdio",
      "command": "uvx",
      "args": ["wpackagist-mcp"]
    }
  }
}
```

### Claude Desktop / Cursor / other clients

```json
{
  "mcpServers": {
    "wpackagist": {
      "command": "uvx",
      "args": ["wpackagist-mcp"]
    }
  }
}
```

To pin a release, use `wpackagist-mcp@1.2.0`. To run the latest unreleased code: `uvx --from git+https://github.com/thamesdevltd/wpackagist-mcp wpackagist-mcp`.

### With pip

```bash
pip install wpackagist-mcp
wpackagist-mcp   # speaks MCP over stdio
```

> If your client can't find `uvx`, use its absolute path (`which uvx`). GUI apps often don't inherit your shell's `PATH`.

---

## Tools

All tools are read-only. Tool arguments are flat; for example, `{"slug": "akismet"}`.

Version handling follows Composer's rules:
- `1.6` equals `1.6.0`.
- Stability order is `dev < alpha < beta < RC < stable`.
- **Pre-releases are never reported as the latest version.** If a newer pre-release exists, it appears separately as `latest_prerelease`.

### `wpackagist_get_latest_version`
The latest stable version, its PHP and WordPress requirements, recent versions, download URL and the Composer name to require.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `slug` | string | required | `woocommerce`, or a full name such as `wp-plugin/woocommerce` |
| `package_type` | `plugin` \| `theme` | inferred, else `plugin` | |
| `registry` | `wpackagist` \| `wp-packages` | inferred, else `wpackagist` | |
| `limit` | int | `10` | Recent versions to list (1–50) |

### `wpackagist_get_all_versions`
The version history, newest first, with download URLs. It takes the same parameters, plus `include_prereleases` (default `false`); `limit` defaults to 50 here (max 500).

### `wpackagist_bulk_latest_versions`
The latest version of up to 20 packages in one call. Duplicates are ignored.

```
"woocommerce"                  → plugin, default registry
"theme:astra"                  → theme
"wp-plugin/akismet"            → wp-packages.org
"wpackagist-theme/twentytwentyfour"
```

### `wpackagist_search`
Keyword search of WordPress.org plugins and themes (`query`, `package_type`: `plugin|theme|any`, `per_page`). Results include `composer_require`, the package name for the chosen `registry`.

### `wpackagist_check_updates`
Compares installed versions with the latest stable versions. Items look like `woocommerce:8.4.0`, `theme:astra:4.1.0` or `wp-plugin/akismet:5.3`. Pass `php_version` and/or `wp_version` to check compatibility too; this works for sites that don't use Composer.

### `wpackagist_audit_project`
Audits a Composer project on your machine. Pass its folder as an absolute `path` (for Bedrock, the Bedrock root), and `include_dev: true` to include dev packages. It reads `composer.lock` for the exact installed versions and `composer.json` for the constraints, so you don't paste anything. It reads only those two files and changes nothing. Network paths (`\\server\share`) are refused.

| Field | Meaning |
|---|---|
| `installed_version` | The version in `composer.lock` |
| `newest_in_constraint` | The newest stable version your constraint allows, which is what `composer update` would install |
| `latest_version` | Latest stable release |
| `update_available` | Whether the latest is newer than the installed version |
| `status` | What to do, e.g. `composer update gives 9.9.8; widen the constraint to get 11.4.1` |

It also points out packages missing from the lock file and locked versions that don't match `composer.json`. Without a `composer.lock`, it falls back to the constraints.

**WordPress core** (`roots/wordpress`, `johnpbloch/wordpress` and similar) is reported in `wordpress_core`, including `newest_in_branch`: the newest patch of the branch you're on, e.g. `6.7.12` for `6.7.1`.

**PHP and WordPress compatibility** is checked for each package:

| Field in `compatibility` | Meaning |
|---|---|
| `checked_version` | The release that was checked: the latest one on WordPress.org |
| `compatible` | `true`: meets every stated requirement. `false`: needs a newer PHP or WordPress. `null`: can't tell |
| `tested_with_your_wordpress` | Whether the author tested it with your WordPress version (plugins only) |
| `issues` | What's wrong, e.g. `needs PHP 8.3 or newer; the project has 8.2` |

Your PHP version comes from `config.platform.php`, or the minimum in `require.php`. A minimum like `>=8.2` doesn't say what the server runs, so a mismatch is then reported as "maybe". Pass `php_version` for a definite answer. Pass `wp_version` to check a WordPress upgrade before you do it.

**Known vulnerabilities** of the installed plugins, themes and WordPress are in each package's `security` field:

| `status` | Meaning |
|---|---|
| `vulnerable` | The installed version is affected. Comes with severity, CVE, links and, when there is one, a `fix` |
| `unconfirmed` | Something is listed, but it isn't clear whether it affects your version. Often it's marked unfixed for an older version and nobody has confirmed a fix |
| `none_known` | Nothing is listed for this version. That isn't proof that it's safe |
| `unknown` | Couldn't be checked: not in the database, a dev or unreleased version, or the lookup failed |

Issues exploited in real attacks are marked `exploited_in_the_wild`. This needs a `composer.lock`. Pass `check_vulnerabilities: false` to turn it off.

### `wpackagist_check_vulnerabilities`
The same check for sites that don't use Composer: pass `packages` with versions (`woocommerce:8.4.0`, `theme:astra:4.1.0`) and/or `wp_version`.

### `wpackagist_parse_composer_json`
For pasted text, when the project isn't on the same machine. Pass the contents of a `composer.json` (and `include_dev: true` to include `require-dev`). For every `wpackagist-*` and `wp-*` dependency it reports:

| Field | Meaning |
|---|---|
| `constraint_lower_bound` | The constraint's lower bound (`^9.0` → `9.0`, `~8.4.0 \|\| ^16.0` → `16.0`) |
| `latest_version` | Latest stable release |
| `newest_in_constraint` | The newest stable version the constraint allows |
| `constraint_allows_latest` | Whether `composer update` can already install the latest, or you need to widen the constraint |
| `update_available` | Whether the latest is newer than the lower bound |

It handles `^`, `~`, `>=`, `<`, `!=`, wildcards (`1.2.*`), AND (space or comma) and OR (`||`). Plugins closed on WordPress.org (for example, for security issues) are reported as errors.

### Example prompts
- *"What's the latest WooCommerce on wp-packages?"*
- *"Which WordPress plugins in ~/Sites/acme/bedrock are outdated?"*
- *"Are the plugins in ~/Sites/acme/bedrock ready for PHP 8.4 and WordPress 7.2?"*
- *"Does ~/Sites/acme/bedrock have plugins with known vulnerabilities?"*
- *"Check my composer.json for outdated WordPress plugins"* (then paste the file)
- *"Are woocommerce 8.4.0, akismet 5.2 and wordfence 7.10 up to date?"*

---

## Bedrock `composer.json` examples

**WP Packages** (`wp-plugin/*` names):

```json
{
  "repositories": [
    { "type": "composer", "url": "https://wp-packages.org", "only": ["wp-plugin/*", "wp-theme/*"] }
  ],
  "require": {
    "wp-plugin/woocommerce": "^9.0",
    "wp-theme/twentytwentyfour": "^1.0"
  }
}
```

**WPackagist** (`wpackagist-plugin/*` names):

```json
{
  "repositories": [
    { "type": "composer", "url": "https://wpackagist.org", "only": ["wpackagist-plugin/*", "wpackagist-theme/*"] }
  ],
  "require": {
    "wpackagist-plugin/woocommerce": "^9.0",
    "wpackagist-theme/twentytwentyfour": "^1.0"
  }
}
```

> Package names differ between the two registries. Switching registries means renaming your `require` entries.

---

## Notes and limits

- **Which version is "latest":** the one WordPress.org declares stable. If a newer tag exists that hasn't been declared stable, it's mentioned in `warnings`.
- **wp-packages.org can lag behind:** some plugins don't tag every release, and those releases are missing there. Results for `wp-plugin/*` and `wp-theme/*` are compared with WordPress.org; when it has a newer version you get `wordpress_org_version` and a warning. Closed plugins are flagged too.
- **Compatibility is what the author states.** WordPress.org only publishes requirements for the current release, so older versions aren't checked, and a plugin can still break on a version it claims to support. Test on staging.
- **Vulnerability data** comes from [WPVulnerability](https://www.wpvulnerability.com) (CC0), which combines CVE, EUVD, JVN, Patchstack, Wordfence and WPScan. The check sends plugin and theme slugs and your WordPress version to `wpvulnerability.net`, never your project name, path or files. Results are cached for an hour while the server runs. Premium and custom plugins aren't covered.
- **Abandoned plugins:** anything not updated for 2 years gets a warning.
- **Release dates:** only the latest version has a date (WordPress.org doesn't publish per-version dates). Otherwise it's shown as `unknown`.
- **Concurrency:** at most 8 upstream requests run at once. `composer.json` audits are capped at 200 WordPress dependencies.
- **Logging:** set `WPACKAGIST_MCP_LOG_LEVEL=INFO` to see request logs on stderr (default `WARNING`).

---

## Releasing (maintainers)

1. Bump `version` in `pyproject.toml` **and** both versions in `server.json` (a test enforces this).
2. Push, then publish a GitHub release tagged `vX.Y.Z`.
3. `publish.yml` uploads to PyPI (Trusted Publishing), then `mcp-registry.yml` updates the
   [MCP Registry](https://registry.modelcontextprotocol.io) entry `io.github.thamesdevltd/wpackagist-mcp`.

## Development

```bash
git clone https://github.com/thamesdevltd/wpackagist-mcp && cd wpackagist-mcp
uv run --group dev pytest       # offline unit tests
uv run python benchmark.py      # live smoke test against the real registries
uv run wpackagist-mcp           # run the server over stdio
```

## Disclaimer

Not affiliated with or endorsed by WordPress.org, Automattic, WP Engine, WPackagist or WP Packages. The server queries public APIs. Please be considerate with request volume.

## License

[MIT](LICENSE) © Thames Dev Ltd

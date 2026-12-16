# wafmap Hub

Every plugin for [wafmap](https://github.com/wafmap/wafmap), the tool that checks what your web perimeter actually enforces: attack categories and vendor detection, the maintainer's own and the community's.

Browse them at **[hub.wafmap.com](https://hub.wafmap.com)**.

Each plugin is a YAML file of one of three kinds: an **attack plugin**, a category of test strings that `wafmap signatures` sends to a site so you can see which ones its WAF blocks; a **vendor plugin**, the signals `wafmap discover` uses to recognise a CDN, WAF or bot-protection vendor; or, from wafmap 1.4.0, a **technique plugin**, ways `wafmap signatures --evasion` reshapes payloads the WAF blocked (another encoding, another request body) to see whether it still blocks them. Plugins hold data only, never code.

## Use a plugin

wafmap comes with the official plugins in `plugins/wafmap/`. From wafmap 1.2.0, get newer ones from the Hub, checked against an index signed by the maintainer:

```bash
wafmap plugins update               # official plugins
wafmap plugins update --community   # also community plugins
```

Test only sites you are authorised to test. To load one plugin by hand (wafmap 1.1.1 or later), download it into a folder of your own, read it, then load that folder:

```bash
mkdir -p hub-plugins
curl -fsSLo hub-plugins/nosql-injection.yaml \
  https://raw.githubusercontent.com/wafmap/wafmap-hub/main/plugins/wafmap/nosql-injection.yaml
wafmap signatures https://your-test-site.example --plugins hub-plugins --only NOSQL_INJECTION
```

Or clone the Hub and load one author's folder:

```bash
git clone https://github.com/wafmap/wafmap-hub.git
wafmap signatures https://your-test-site.example --plugins wafmap-hub/plugins/wafmap
```

Point `--plugins` at a specific folder, not the whole clone: wafmap loads every plugin in the folder and its subfolders, and runs all of them unless you pick some with `--only`.

Each plugin's page on [hub.wafmap.com](https://hub.wafmap.com) shows its payloads, sources and the exact commands.

## What "reviewed" means

Every plugin is checked automatically and reviewed by the wafmap maintainer before it is merged. Review checks that a plugin is well formed, safe to send and sourced. It does not mean the plugin was validated against real WAFs in a lab, or that a blocked test string proves a site is protected. See [how wafmap reads results](https://github.com/wafmap/wafmap/blob/main/docs/METHODOLOGY.md).

Plugins under `plugins/wafmap/` are written by the wafmap maintainer and are the ones wafmap ships. Every other folder belongs to the GitHub user it is named after.

## Contribute a plugin

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: add `plugins/<your-github-handle>/<id>.yaml`, run `wafmap plugins validate --strict` on it, sign off your commits, and open a pull request.

## Report a problem

- **A plugin that is wrong or broken:** [open an issue](https://github.com/wafmap/wafmap-hub/issues/new/choose).
- **A plugin that is unsafe or malicious:** report it privately, as [SECURITY.md](SECURITY.md) describes.

## License

The plugins and the code in this repository are licensed under the [Apache License 2.0](LICENSE). Each plugin also states its licence in its `license` field. wafmap itself has [its own licence](https://github.com/wafmap/wafmap#license).

# Contributing a plugin

Thanks for adding to the Hub. A plugin here is a YAML file of one of three kinds:

- **An attack plugin:** a category of test strings that `wafmap signatures` sends ([format](https://github.com/wafmap/wafmap#attack-plugin)).
- **A vendor plugin:** the signals `wafmap discover` uses to recognise a CDN, WAF, bot-protection or other infrastructure vendor: response headers, cookies, DNS names, IP ranges and block pages ([format](https://github.com/wafmap/wafmap#detection-plugin)). See [vendor plugins](#vendor-plugins) below.
- **A technique plugin** (wafmap 1.4.0 and later): ways `wafmap signatures --evasion` reshapes payloads the WAF already blocked, such as another encoding or a different request body, to see whether it still blocks them. See [technique plugins](#technique-plugins) below.

Every plugin wafmap ships comes from this Hub: the maintainer's own are in `plugins/wafmap/`.

## 1. Write the plugin

Put it at `plugins/<your-github-handle>/<id>.yaml`, all in lowercase. The folder is your GitHub handle, and the file name is the plugin's `id`.

```yaml
schema_version: "1"
id: example-category                  # the file name, without .yaml
version: "1.0.0"                      # bump it whenever the content changes
author: your-github-handle            # the folder name
license: Apache-2.0                   # Hub plugins are Apache-2.0
references:                           # public https:// sources for the payloads
  - "https://owasp.org/..."
min_wafmap_version: "1.1.0"           # the oldest wafmap the plugin works with
tags: [injection]
family: injection                     # optional: where hub.wafmap.com lists it (injection, client-side,
                                      # server-side, evasion or other)

name: EXAMPLE_CATEGORY                # what users pass to --only; unique in the Hub and in wafmap
description: What this category tests, in one or two sentences.
cwe: "Example weakness (CWE-000)"
request:
  param: "q"
match_criteria:
  error_signatures:                   # app error text: the payload reached the app
    - "<error message the app prints>"
payloads:
  - id: first_case
    payload: "<test string>"
    description: What this payload checks
```

## 2. What a plugin must meet

Checked automatically on every pull request:

- `wafmap plugins validate --strict` passes, with no errors.
- The path is `plugins/<author>/<id>.yaml`, and `author` and `id` match it.
- `license` is `Apache-2.0`, and `schema_version`, `min_wafmap_version` and `description` are set.
- `version` is three plain numbers such as `1.0.0`, with no `-rc.1` or `+build` part.
- `name` isn't used by another Hub plugin or by a plugin bundled with wafmap, and doesn't imitate one with lookalike or invisible characters.
- The file is at most 64 KB, with at most 50 payloads, written as plain YAML: no anchors or aliases (`&`, `*`), no tags such as `!!binary` and no key given twice.
- `description` is at most 400 characters, with at most 10 `references` and 10 `tags`. Your folder holds at most 50 plugins.
- Every entry in `references` is a public `https://` address.
- No payload makes the target contact a real host or a public IP address, whether in a URL, after `//` or `@`, or as the argument of a command such as `curl` or `nslookup`. Use `wafmap.invalid` (or another reserved name such as `example.com`) for any host name in a payload. This covers everything a payload sends, including header, cookie and form field names.
- No payload is destructive: nothing that deletes data or files, or shuts anything down. The automatic check catches common forms only; the reviewer checks the rest.
- Pull requests only change files in your own folder, `plugins/<your-github-handle>/`, with no symbolic links or submodules.

Checked by the reviewer:

- **Each payload is a test string, not an exploit.** It should trigger a WAF rule without harming the target. For a CVE, use a test request the vendor published, or a string verified in a lab. Recently disclosed CVEs that are still being exploited wait until such a test request exists: a string a WAF would block for them is often close to a working exploit. This is the same rule wafmap follows for its own plugins ([methodology](https://github.com/wafmap/wafmap/blob/main/docs/METHODOLOGY.md#which-cve-test-content-wafmap-publishes)).
- **Sources are public and support the payloads.** Link advisories, vendor documentation or well-known references, not private write-ups.
- **The category is something a WAF should block,** not ordinary requests.
- **Payloads that make the target wait** (`SLEEP`, `pg_sleep`, `WAITFOR DELAY`, `BENCHMARK`) need a short delay and a good reason.
- **You wrote it, or may contribute it** under Apache-2.0 (see sign-off below).

Test your plugin only against sites you are authorised to test, such as your own lab:

```bash
pipx install wafmap
wafmap plugins validate --strict plugins/your-github-handle/
wafmap signatures https://your-lab.example --plugins plugins/your-github-handle --only EXAMPLE_CATEGORY
```

## Vendor plugins

A vendor plugin uses the same metadata as above, then the vendor's signals instead of payloads:

```yaml
schema_version: "1"
id: example-cdn
version: "1.0.0"
author: your-github-handle
license: Apache-2.0
references:                           # required: where each signal is documented
  - "https://docs.example-cdn.com/response-headers"
min_wafmap_version: "1.2.0"

name: "Example CDN"                   # shown in results; unique among vendors
description: Detects Example CDN, a CDN / edge network, from its response headers.
type: "cdn"                           # cdn, waf, bot or other
patterns:
  - header: "x-example-cache"
  - header: "server"
    contains: "examplecdn"
cookies: ["__excdn"]
cname: ["edge.example-cdn.net"]
```

Checked automatically, on top of the rules above that apply to every plugin:

- `type` is one of `cdn`, `waf`, `bot` or `other`, and `references` lists at least one public source.
- No regular expressions (`regex`, `body_regex`): they run against every site's headers and pages, so only the maintainer's plugins may use them. Use `contains`, a header name, cookies or block-page text instead. wafmap skips a community vendor plugin that has one, too.
- `ip_ranges`, if given, are public networks no broader than a /8 (IPv4) or /16 (IPv6), at most 2,000 of them.
- `cname` entries are DNS names; header, cookie and block-page text is at most 200 characters.
- A `block_page` with `body` text also gives a `status` list, and each text is at least 8 characters that only the vendor's block page shows.

Checked by the reviewer:

- **Every signal is documented.** Vendor documentation or a well-established public fingerprint, linked in `references`. Leave a signal out rather than guess: a wrong one names a vendor that isn't there.
- **Generic signals are marked `weight: weak`**, such as a header many products send. A vendor is confirmed by one strong signal or two different weak ones.
- **Block-page text is specific to the vendor,** not words an ordinary error page could show.

Vendor plugins send nothing to the site, so the payload rules don't apply to them.

## Technique plugins

A technique plugin uses the same metadata as above, with `min_wafmap_version: "1.4.0"` or later, then `variants` instead of payloads. Each variant is a short list of transforms wafmap applies to a payload the WAF blocked in its plain form; the result is reported as held (still blocked) or got through:

```yaml
schema_version: "1"
id: sql-inline-comments
version: "1.0.0"
author: your-handle
license: Apache-2.0
min_wafmap_version: "1.4.0"
references:
  - "https://dev.mysql.com/doc/refman/8.4/en/comments.html"
name: SQL_INLINE_COMMENTS
description: Writes the spaces in a SQL injection as empty comments, which databases read as whitespace.
family: syntax                      # encoding, syntax or request
applies_to:
  categories: [SQL_Injection]       # or tags, or sent_in (query, form, json, multipart, cookie, header, path); or: any
variants:
  - id: comment_spaces
    description: Every space becomes /**/
    transforms:
      - replace: {" ": "/**/"}
```

The transforms are wafmap's own, so a technique holds data only:

- **Text changes**, first: `case` (upper, lower, alternate, scrambled), `replace` (literal text, at most 20 pairs) and `html_entities` (decimal or hex). A `replace` can't come after a scrambled `case`, because what it would match can't be checked.
- **One encoding** at most, after them: `percent_encode`, `double_percent_encode` or `percent_u`.
- **Request changes:** `placement` (query, form, json, multipart), `duplicate_param`, `content_type` (from a fixed list) and `pad_body` (1 KB to 1 MB of harmless padding before the payload).

wafmap only uses a variant where it fits: a payload sent in a header gets text changes only, for example. `wafmap plugins validate` (1.4.0 or later) checks the transforms and says which ones don't fit.

Checked automatically, on top of the rules for every plugin:

- `family`, `applies_to` and `references` are required; at most 20 variants per plugin.
- Text a `replace` adds gets the payload rules: no real host, nothing destructive. It is checked alone, and inside every Hub payload of the categories the technique applies to, so two harmless halves can't join into a harmful payload.

Checked by the reviewer:

- **The behaviour it relies on is documented,** in a standard, the vendor's own documentation or a well-known public write-up, linked in `references`.
- **A technique aimed at one vendor's product** is published only when that vendor documents the behaviour, when it is already widely public, or when it was reported to the vendor and fixed (or 90 days have passed since the report). Report a new one to the vendor first, not here.
- **Variants keep the payload's meaning.** A reshaped payload the target can't read the same way tests nothing: entities apply to HTML attacks, not SQL, for example.

## 3. Sign off your commits

Every commit you write needs a `Signed-off-by` line (merge commits, such as the one GitHub's **Update branch** button makes, don't), which certifies the [Developer Certificate of Origin](https://developercertificate.org/): that you wrote the change or otherwise have the right to submit it under the project's licence. `git commit -s` adds it:

```
Signed-off-by: Your Name <you@example.com>
```

The email must be the commit's author email. To sign off commits you have already made: `git rebase --signoff main`, then force-push your branch.

No contributor agreement is needed beyond this.

## 4. Open a pull request

One plugin per pull request makes review quicker. Say how you tested it and against what (a lab, a WAF product and version), without naming sites you don't own.

Review is done by one maintainer, usually within a week. The maintainer may ask for changes, and may decline a plugin that doesn't meet the criteria above.

## Updating and removing plugins

To change a plugin, edit it in a pull request and bump its `version`. To remove one of yours, open a pull request deleting it. The maintainer may remove a plugin that turns out to be unsafe, wrong or not licensed as stated; see [SECURITY.md](SECURITY.md).

## The code in this repository

The scripts that check plugins and build [hub.wafmap.com](https://hub.wafmap.com) are maintained by the wafmap maintainer. Pull requests are for plugins; open an issue to suggest changes to the scripts or the site.

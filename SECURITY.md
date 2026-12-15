# Security

## Report an unsafe or malicious plugin

If a plugin in the Hub could harm the sites it is sent to, leaks something it shouldn't, or isn't what it claims to be, report it privately: use **[Report a vulnerability](https://github.com/wafmap/wafmap-hub/security/advisories/new)** on this repository. Please don't open a public issue for it.

Include the plugin's path, what is wrong and, if you can, how you found it.

For a problem in wafmap itself, report it to [wafmap's repository](https://github.com/wafmap/wafmap/security/advisories/new) instead.

## What happens next

The maintainer aims to reply within a few days. A plugin that is unsafe or malicious is removed from the Hub straight away. The maintainer then publishes a new signed index without it, which takes it off [hub.wafmap.com](https://hub.wafmap.com). The removal is noted in the pull request that removes it.

`wafmap plugins update` installs only what the current index lists, so the next update also removes the plugin from computers that got it that way, and wafmap refuses an older index that would bring it back. wafmap doesn't update plugins by itself, though: until you run an update, the plugin stays on your machine, and so does any copy you downloaded by hand or cloned. Check the Hub's commit history if you keep local copies.

## What the Hub checks

Every pull request is checked automatically (format, paths, licence, payloads that contact real hosts or destroy data) and reviewed by the maintainer before it is merged. Checks run without secrets or write access, and always with the checker from `main`, so a pull request can't change the rules it is checked against. Review lowers the risk of a bad plugin; it can't rule it out. Read a plugin before you run it, and run plugins only against sites you are authorised to test.

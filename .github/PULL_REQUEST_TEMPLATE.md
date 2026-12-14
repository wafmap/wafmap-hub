<!-- Thanks for contributing. One plugin per pull request makes review quicker. -->

**Plugin:** `plugins/<your-github-handle>/<id>.yaml`

**What it tests:**

**Sources:** <!-- public advisories, vendor docs or references for the payloads -->

**How I tested it:** <!-- your lab, and the WAF product and version if any. Don't name sites you don't own. -->

- [ ] `wafmap plugins validate --strict` passes on the file.
- [ ] Each payload is a test string that triggers a WAF rule without harming the target.
- [ ] Every commit is signed off (`git commit -s`): I wrote this, or may contribute it, under Apache-2.0.
- [ ] I tested it only against sites I am authorised to test.

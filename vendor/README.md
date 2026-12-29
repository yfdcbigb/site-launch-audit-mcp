# Vendored audit engines

Unmodified copies from our own MIT-licensed CLI repositories, so that this package works on its own:

| File | Source |
| --- | --- |
| `lib/scan.mjs` | [aeo-fixer-cli](https://github.com/yfdcbigb/aeo-fixer-cli) |
| `bin/inboxfix.mjs` | [inboxfix-cli](https://github.com/yfdcbigb/inboxfix-cli) |
| `bin/headerfix.mjs` | [headerfix-cli](https://github.com/yfdcbigb/headerfix-cli) |
| `lib/safe-fetch.mjs` | identical in all three |

Do not edit these files here. Change the source repository, then run `node scripts/vendor.mjs <directory with the three checkouts>`.

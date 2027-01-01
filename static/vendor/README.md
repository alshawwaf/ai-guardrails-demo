# Third-party front-end files

The app serves these files itself, so no page needs the internet. They are copied unchanged from the npm
registry. Do not edit them. `tests/frontend/test_static_rules.py` checks every file against this table.

| File | Package | Version | Licence | Source |
|---|---|---|---|---|
| `chart.umd.js` | chart.js (`dist/chart.umd.min.js`) | 4.6.4 | MIT (`chart-LICENSE.md`) | https://github.com/chartjs/Chart.js |
| `swagger-ui/` | swagger-ui-dist | 5.36.0 | Apache-2.0 (`swagger-ui/LICENSE`, `swagger-ui/NOTICE`) | https://github.com/swagger-api/swagger-ui |
| `fonts/inter-*` | @fontsource-variable/inter | 6.0.2 | OFL-1.1 (`fonts/inter-LICENSE.txt`) | https://github.com/fontsource/font-files |
| `fonts/jetbrains-mono-*` | @fontsource-variable/jetbrains-mono | 6.0.2 | OFL-1.1 (`fonts/jetbrains-mono-LICENSE.txt`) | https://github.com/fontsource/font-files |

## Update a package

1. Run `npm pack <package>@<version>` in an empty folder and unpack the file.
2. Copy the files listed above, including the licence.
3. Change the version and the checksums on this page.
4. Run `python -m pytest tests/frontend` and look at the pages that use the package.

## Checksums (SHA-256)

```
41a84aa2caba645f966a18d9c2056b73e6d3a81d80bc0046bc0011a2634d4cce  chart-LICENSE.md
372b48e7d4d88925b6209150e6089664f6fa8665bddf265d9996498c4d9f1f2f  chart.umd.js
5b9321a4298cfeb6b34354164a1c3afc3db114569984c502b9b35d988fd58c57  fonts/inter-LICENSE.txt
35b75a84a2e9c82874ad9829b1248b70c939fe440f1a57658ba3c0843ceb9d29  fonts/inter-latin-ext-wght-normal.woff2
6b956daf69c81a610264f0898ea5ba954398ce3459d3bf20e17cfb2ebfd67258  fonts/inter-latin-wght-normal.woff2
b2fe5e8987594e9ffd1d2ca52a2f5d73eb8335243893c5d6254b5ad69269591d  fonts/jetbrains-mono-LICENSE.txt
1c42d431a59e0e33a4ed1eedef5e3c4a0b20ac829303d322fc8a5a3c261c908e  fonts/jetbrains-mono-latin-ext-wght-normal.woff2
71994b58182d2fc513ba3b7b540a23e4c9b27f75012c14c330229ee7ad0f228a  fonts/jetbrains-mono-latin-wght-normal.woff2
cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30  swagger-ui/LICENSE
0d20d1adef18aee3f40dd258172155521ce702ac445cb5f7b7d60ed32dad2fb2  swagger-ui/NOTICE
b164c5a22535e40dae08c00271674a67e437ec195098c55fcedf8ffac7ac3c88  swagger-ui/swagger-ui-bundle.js
37eb6e7e59aed57b2c1acf076574b818ea07b74265717e0bd67b59e0baf9abbb  swagger-ui/swagger-ui-bundle.js.LICENSE.txt
7eb9f5a125e4bc9b3f0b71869b66d1a3d7c501f972f53d44ef91c2ae6c5bda5e  swagger-ui/swagger-ui.css
```

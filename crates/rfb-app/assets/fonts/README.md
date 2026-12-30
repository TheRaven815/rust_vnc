# Bundled fonts

| File | Source | License |
| --- | --- | --- |
| `Inter.ttf` | Inter 4.001, variable, from [google/fonts](https://github.com/google/fonts/tree/main/ofl/inter) | [SIL OFL 1.1](Inter-LICENSE.txt) |
| `Lucide-subset.ttf` | [lucide-static 0.544.0](https://www.npmjs.com/package/lucide-static/v/0.544.0), `font/lucide.ttf` | [ISC / MIT](Lucide-LICENSE.txt) |

`Lucide-subset.ttf` holds only the icons listed in `Icon` in `src/theme.rs`. To add one, find its
code in `lucide.css`, add it to the list and build the subset again with
[fonttools](https://pypi.org/project/fonttools/):

```sh
pyftsubset lucide.ttf --output-file=Lucide-subset.ttf --unicodes=E11D,E087,… --no-hinting --layout-features=
```

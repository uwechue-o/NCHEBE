# Published test vectors

Copied byte-for-byte from their upstream sources and used unchanged by `KnownAnswerTest` and
`CctvAgeTest`. Line-ending conversion is disabled for this folder (see `.gitattributes`).

| Folder or file | Source | Upstream commit | Licence |
|---|---|---|---|
| `cctv-age/` | [C2SP/CCTV](https://github.com/C2SP/CCTV), `age/testdata`: the age project's official test suite | `b88c4b206254ac543df240097e0f1fcc6a664821` | 0BSD, CC0 1.0 or Unlicense |
| `ml-kem-768-intermediate.txt` | [C2SP/CCTV](https://github.com/C2SP/CCTV), `ML-KEM/intermediate/ML-KEM-768.txt` | `b88c4b206254ac543df240097e0f1fcc6a664821` | 0BSD, CC0 1.0 or Unlicense |
| `xwing-test-vectors.json` | [draft-connolly-cfrg-xwing-kem](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem), `spec/test-vectors.json` | `984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd` | IETF Trust, Revised BSD (code components) |

The ML-DSA-65 accumulated results checked by `KnownAnswerTest` come from
`ML-DSA/accumulated/README.md` in the same CCTV commit.

To update, copy the files again from a newer upstream commit and update this table.

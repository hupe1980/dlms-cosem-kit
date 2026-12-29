# Captures from real meters

These frames come from meters, not from this project. Where a capture identified a meter, the
identifiers were replaced; the table says how. The expected values in `tests/captures.rs`
are those the source projects publish next to each capture. Lines that start with `#` are
comments. The files are not part of the published crate.

| File | Meter and framing | Source file | Changes |
|---|---|---|---|
| `aidon.hex` | Aidon, Norwegian HAN port, HDLC | amshan `tests/corpus/issue044_aidon_hdlc_28.hex` | none |
| `kamstrup.hex` | Kamstrup, Norwegian HAN port, HDLC | amshan `tests/corpus/issue033_kamstrup_hdlc_11.hex` | none |
| `kaifa_ma304.hex` | Kaifa MA304H3E, HDLC, time with a type tag | amshan `tests/corpus/issue055_kaifa_hdlc_15.hex` | none |
| `iskra_am550.hex` | Iskraemeco AM550, one push over three HDLC UI frames | dlms_parser `tests/dumps/hdlc_iskra550.log` | meter ids replaced, one checksum recomputed |
| `landis_gyr_e450.hex` | Landis+Gyr E450, transfer blocks in HDLC UI frames, authenticated and encrypted | dlms_parser `tests/dumps/hdlc_landis_gyr_e450.log` | encrypted again: system title and keys replaced |
| `landis_gyr_e450_cyprus.hex` | Landis+Gyr E450, Cyprus, transfer blocks in HDLC UI frames, the push begins with its own object list | dlms_parser `tests/dumps/hdlc_landis_gyr_e450_cyprus.log` | none |
| `netz_noe_mbus.hex` | Kaifa, Netz NÖ customer port, two M-Bus frames, encrypted only | dlms_parser `tests/dumps/mbus_netz_noe_p1.log` | encrypted again: system title, key and serial number replaced |

The expected values come from `tests/__snapshots__/test_corpus.ambr` (amshan) and from
`tests/expected/*.h` and `tests/dumps/*_decoded.xml` (dlms_parser).

amshan had already replaced the meter ids in its files.

The two encrypted captures were decrypted, given made-up identifiers, and encrypted again under
the test keys in `tests/captures.rs`, with the Python `cryptography` package and no code of this
crate. The tag of the original E450 message was verified first. The framing, the control bytes,
the counters and all other content are those of the meter. These two files are therefore evidence
for framing and content, not for the cipher; the cipher is checked against NIST vectors.

| Project | Commit | Licence |
|---|---|---|
| <https://github.com/toreamun/amshan> | `56939f7d7e907c923e1774461be2e25423715f65` | MIT, `LICENSE-amshan` |
| <https://github.com/esphome-libs/dlms_parser> | `77c208d781f3a45bd6d707edb6142689e33ab0f5` | Apache-2.0, `LICENSE-dlms_parser` |

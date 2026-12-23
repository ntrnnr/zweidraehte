# Licensing

License names follow the [SPDX License List](https://spdx.org/licenses/).

The license for this project is [AGPL-3.0-only](LICENSE).

## Dual licensing

zweidraehte is dual-licensed:

1. **AGPL-3.0-only**. Section 6 covers distribution of object code,
   including firmware. Section 13 covers offering the source of a modified
   version to users who interact with it over a network. See [LICENSE](LICENSE).

2. **Commercial license** — for building proprietary devices or
   products on top of zweidraehte without the obligations of the AGPL,
   a commercial license is available from Netrunner UG. Contact
   <info@netrunner.info>.

## Contributions

So that dual licensing remains possible, every contribution must be
covered by the [Netrunner UG Software Grant and Contributor License
Agreement](CLA.md), which grants Netrunner UG the rights needed to
distribute the contribution under both licenses. Contributors keep the
copyright to their work, and the agreement contains a promise in
return: community contributions will always also be available under an
OSI-approved open-source license — they can never become
proprietary-only. See [CONTRIBUTING.md](CONTRIBUTING.md) for the
process.

## Vendored third-party code

These files retain their original upstream license and are **not**
covered by the dual-licensing terms above:

```
crates/zweidraehte-proto/src/util/packets/buffer.rs
crates/zweidraehte-proto/src/util/packets/parsing.rs
crates/zweidraehte-proto/src/util/packets/records.rs
crates/zweidraehte-proto/src/util/packets/util.rs
```

Taken from the Fuchsia `packet` library and modified. Copyright The
Fuchsia Authors; BSD-style license — see
[FUCHSIA_LICENSE](FUCHSIA_LICENSE).

```
crates/zweidraehte-download/src/build/transliteration.tsv
```

Character transliteration tables, converted to a tab-separated form:

- The tables of the Python package `unidecode` 0.04.7 (2011), a port of
  Sean M. Burke's Perl module Text::Unidecode. Copyright 2001 Sean M.
  Burke, 2009 Tomaz Solc. Distributed under the same terms as Perl:
  the Artistic License 1.0, or the GNU General Public License version 1
  or (at your option) any later version. Later releases of the Python
  package are under the GPL alone; nothing of them is used.
- Sixteen characters as Unidecode.NET 1.3.0 changed them. Copyright 2020
  Dima Stefantsov, Vitalii Ganzha, Sergey Kuznetsov; MIT License.

The head of the file names the changed characters and nothing else is
changed.

## Fonts in the desktop UI

A built `zweidraehte-ui` contains these fonts. The first is in this
repository, the others come from the crates it depends on:

- Text is set in Noto Sans, regular and semibold, in
  `tools/zweidraehte-ui/assets/fonts`. Copyright 2022 The Noto Project
  Authors; SIL Open Font License 1.1, whose text is beside the files. They
  are cut down to the Latin, Greek and Cyrillic letters and common signs.
- The icons are the Phosphor icon font, from the crate `egui-phosphor`.
  Copyright 2023 Phosphor Icons; MIT License.
- The fonts for what Noto Sans lacks come with egui, from the crate `epaint_default_fonts`,
  which holds their licenses: Ubuntu Light (Ubuntu Font Licence 1.0),
  Hack (MIT License and Bitstream Vera License) and five glyphs of
  emoji-icon-font (MIT License).

A distributed program has to carry these notices.

## Trademarks

KNX® is a registered trademark of the KNX Association. This project is
not affiliated with or certified by the KNX Association.

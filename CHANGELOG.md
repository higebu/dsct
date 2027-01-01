# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
## [0.3.3] - 2027-01-01

### 🐛 Bug Fixes

- Update packet-dissector to 0.6.3
- *(deps)* Update sqlparser to 0.64.0
- Satisfy clippy needless_range_loop in filter bitmap
- *(deps)* Update rust crate rusqlite to 0.44
- *(sqlite)* Port ToSql impl to rusqlite 0.44 Assign API
- Skip nested children in field lookups
- Share one cache directory resolver
- Treat empty XDG history path variables as unset
- Stop session tests from mutating process environment
- Bind MCP tools mut only when sqlite is enabled

### 💼 Other

- Merge pull request #173 from higebu/renovate/bencherdev-bencher-digest
- Merge branch 'main' into renovate/dtolnay-rust-toolchain-digest
- Merge branch 'main' into renovate/taiki-e-install-action-digest
- Merge pull request #183 from higebu/renovate/taiki-e-install-action-digest
- Merge pull request #182 from higebu/renovate/bencherdev-bencher-digest
- Merge pull request #194 from higebu/renovate/toml-1.x-lockfile
- Merge pull request #199 from higebu/renovate/clap-4.x-lockfile
- Merge pull request #202 from higebu/renovate/bencherdev-bencher-digest
- Merge pull request #219 from higebu/renovate/taiki-e-install-action-digest
- Merge pull request #218 from higebu/renovate/dtolnay-rust-toolchain-digest
- Merge pull request #223 from higebu/renovate/bencherdev-bencher-digest
- Merge pull request #224 from higebu/renovate/bencherdev-bencher-digest
- Merge pull request #228 from higebu/renovate/bencherdev-bencher-digest
- Merge pull request #226 from higebu/renovate/lock-file-maintenance
- Merge pull request #232 from higebu/cursor/top-level-field-lookup-4b66
- Merge pull request #250 from higebu/renovate/taiki-e-install-action-digest
- Merge pull request #248 from higebu/renovate/codecov-codecov-action-digest
- Merge pull request #252 from higebu/renovate/taiki-e-install-action-digest
- Merge pull request #256 from higebu/renovate/taiki-e-install-action-digest
- Merge pull request #259 from higebu/renovate/bencherdev-bencher-digest
- Merge pull request #262 from higebu/renovate/bencherdev-bencher-digest
- Merge pull request #266 from higebu/renovate/thiserror-2.x-lockfile
- Merge pull request #267 from higebu/renovate/taiki-e-install-action-digest
- Merge pull request #268 from higebu/renovate/lru-0.x-lockfile
- Merge pull request #269 from higebu/renovate/bencherdev-bencher-digest

### 📚 Documentation

- Make AGENTS.md list the same checks as CI
- Describe the shared cache directory in the README

### 🧪 Testing

- Cover top-level field lookup paths
- Require justfile to list CI check commands
- Read cargo checks from multiline CI run blocks
- Ban unused_imports allows in src
- Cover cache_dir::from_env and default_db_path
- Ban extra XDG_CACHE_HOME readers and drop racing env tests
- Cover cache-dir ban failures and default_db_path
- Use tempfile and require a protocol_name completion
- Cover Session::open after cache-dir injection
- Ignore set_var mentions in comments

### ⚙️ Miscellaneous Tasks

- Skip coverage job on Renovate PRs
- Drop stale unused_imports allow in arp tests

### 📦 Dependencies

- *(deps)* Update bencherdev/bencher digest to 3bff0e0 ([#171](https://github.com/higebu/dsct/issues/171))
- *(deps)* Update bencherdev/bencher digest to c35a046
- *(deps)* Update taiki-e/install-action digest to cfdb7ed
- *(deps)* Lock file maintenance ([#177](https://github.com/higebu/dsct/issues/177))
- *(deps)* Update bencherdev/bencher digest to 5ee7ef3 ([#176](https://github.com/higebu/dsct/issues/176))
- *(deps)* Update bencherdev/bencher digest to 15974c3 ([#179](https://github.com/higebu/dsct/issues/179))
- *(deps)* Update dtolnay/rust-toolchain digest to 3900882
- *(deps)* Update taiki-e/install-action digest to ab49d3c
- *(deps)* Update bencherdev/bencher digest to a39a1f4
- *(deps)* Update rust crate clap to v4.6.8
- *(deps)* Update taiki-e/install-action digest to 75a7c0f
- *(deps)* Update rust crate clap to v4.6.9
- *(deps)* Update rust crate lru to v0.19.1
- *(deps)* Update rust crate toml to v1.2.2
- *(deps)* Update taiki-e/install-action digest to 25f51f6
- *(deps)* Update taiki-e/install-action digest to fe3acb5
- *(deps)* Lock file maintenance
- *(deps)* Update rust crate lru to v0.19.2
- *(deps)* Update rust crate clap to v4.6.10
- *(deps)* Update rust crate toml to v1.2.3
- *(deps)* Update taiki-e/install-action digest to 893d6ee
- *(deps)* Update bencherdev/bencher digest to 18a624c
- *(deps)* Update taiki-e/install-action digest to 073e1fd
- *(deps)* Update bencherdev/bencher digest to 7c748f9
- *(deps)* Update bencherdev/bencher digest to ee59738
- *(deps)* Lock file maintenance
- *(deps)* Update bencherdev/bencher digest to c1af422
- *(deps)* Update taiki-e/install-action digest to 43dc658
- *(deps)* Update taiki-e/install-action digest to b581dad
- *(deps)* Update taiki-e/install-action digest to b5eb956
- *(deps)* Update taiki-e/install-action digest to ba5e746
- *(deps)* Lock file maintenance
- *(deps)* Update dependency taplo-cli to v0.10.0
- *(deps)* Update taiki-e/install-action digest to 9f78f43
- *(deps)* Update rust crate serde to v1.0.230
- *(deps)* Update dtolnay/rust-toolchain digest to e3de266
- *(deps)* Update taiki-e/install-action digest to ddbdb3c
- *(deps)* Update bencherdev/bencher digest to 746882f
- *(deps)* Update taiki-e/install-action digest to b1bff72
- *(deps)* Update taiki-e/install-action digest to 6b1983e
- *(deps)* Update bencherdev/bencher digest to a27c9e0
- *(deps)* Update bencherdev/bencher digest to 693dc16
- *(deps)* Update taiki-e/install-action digest to 062d828
- *(deps)* Lock file maintenance
- *(deps)* Update taiki-e/install-action digest to 796b71f
- *(deps)* Update bencherdev/bencher digest to 8481088
- *(deps)* Update taiki-e/install-action digest to 501bf35
- *(deps)* Update bencherdev/bencher digest to c6b42f1
- *(deps)* Update taiki-e/install-action digest to 8ec25d6
- *(deps)* Lock file maintenance
- *(deps)* Update taiki-e/install-action digest to cb21635
- *(deps)* Update rust crate rustix to v1.1.7
- *(deps)* Update bencherdev/bencher digest to 7a48a9f
- *(deps)* Update taiki-e/install-action digest to 4fead11
- *(deps)* Update rust crate thiserror to v2.0.23
- *(deps)* Update codecov/codecov-action digest to 84b9289
- *(deps)* Update rust crate thiserror to v2.0.24
- *(deps)* Update taiki-e/install-action digest to f3a5dec
- *(deps)* Update bencherdev/bencher digest to b17f70b
- *(deps)* Update bencherdev/bencher digest to 9e2d4c4
- *(deps)* Update taiki-e/install-action digest to fa9a249
- *(deps)* Update bencherdev/bencher digest to 126e394
- *(deps)* Update bencherdev/bencher digest to 45d5d1d
- *(deps)* Update taiki-e/install-action digest to b36b4e6
- *(deps)* Update bencherdev/bencher digest to b3564a1
- *(deps)* Update rust crate thiserror to v2.0.27
- *(deps)* Update taiki-e/install-action digest to 72c3ce8
- *(deps)* Update rust crate lru to v0.19.3
- *(deps)* Update bencherdev/bencher digest to af88570
- *(deps)* Update taiki-e/install-action digest to fe39cc1
- *(deps)* Update bencherdev/bencher digest to e580a59
- *(deps)* Update rust crate serde_json to v1.0.158
- *(deps)* Update rust crate thiserror to v2.0.28
- *(deps)* Update bencherdev/bencher digest to 725e919
- *(deps)* Update taiki-e/install-action digest to 2e53f20
- *(deps)* Update rust crate lru to v0.19.4
- *(deps)* Update taiki-e/install-action digest to 3e258e9
- *(deps)* Update rust crate thiserror to v2.0.30
- *(deps)* Update bencherdev/bencher digest to 749d838
## [0.3.2] - 2026-11-07

### ⚙️ Miscellaneous Tasks

- *(release)* Build Apple Silicon binaries on macos-15
## [0.3.1] - 2026-11-07

### 🐛 Bug Fixes

- *(deps)* Update rust crate lru to 0.19
- *(deps)* Update rusqlite to 0.41 and bump MSRV to 1.89
- Update packet-dissector to 0.6.2

### 💼 Other

- Merge pull request #130 from higebu/renovate/lru-0.x
- Merge pull request #163 from higebu/renovate/bencherdev-bencher-digest
- Merge pull request #145 from higebu/renovate/lock-file-maintenance

### 🚜 Refactor

- Split a frontend-agnostic Session out of the TUI ([#164](https://github.com/higebu/dsct/issues/164))

### 📦 Dependencies

- *(deps)* Update taiki-e/install-action digest to 861a07c ([#109](https://github.com/higebu/dsct/issues/109))
- *(deps)* Update bencherdev/bencher digest to 3114639 ([#108](https://github.com/higebu/dsct/issues/108))
- *(deps)* Update dtolnay/rust-toolchain digest to 89b1218 ([#107](https://github.com/higebu/dsct/issues/107))
- *(deps)* Update taiki-e/install-action digest to e407f7b ([#111](https://github.com/higebu/dsct/issues/111))
- *(deps)* Update taiki-e/install-action digest to 183e429 ([#114](https://github.com/higebu/dsct/issues/114))
- *(deps)* Update taiki-e/install-action digest to f7e5d7c ([#115](https://github.com/higebu/dsct/issues/115))
- *(deps)* Update rust crate toml to v1.1.7 ([#117](https://github.com/higebu/dsct/issues/117))
- *(deps)* Update release-plz/action digest to 18641b6 ([#116](https://github.com/higebu/dsct/issues/116))
- *(deps)* Update rust crate toml to v1.1.8 ([#119](https://github.com/higebu/dsct/issues/119))
- *(deps)* Update release-plz/action digest to f393a7b ([#121](https://github.com/higebu/dsct/issues/121))
- *(deps)* Update rust crate serde_json to v1.0.152 ([#122](https://github.com/higebu/dsct/issues/122))
- *(deps)* Update rust crate serde_json to v1.0.154 ([#123](https://github.com/higebu/dsct/issues/123))
- *(deps)* Update bencherdev/bencher digest to f5e5b73 ([#112](https://github.com/higebu/dsct/issues/112))
- *(deps)* Update dtolnay/rust-toolchain digest to 686976e ([#118](https://github.com/higebu/dsct/issues/118))
- *(deps)* Lock file maintenance ([#113](https://github.com/higebu/dsct/issues/113))
- *(deps)* Update release-plz/action digest to 8921286 ([#125](https://github.com/higebu/dsct/issues/125))
- *(deps)* Update actions/create-github-app-token digest to 64ab729 ([#124](https://github.com/higebu/dsct/issues/124))
- *(deps)* Update dtolnay/rust-toolchain digest to b725eda ([#127](https://github.com/higebu/dsct/issues/127))
- *(deps)* Update bencherdev/bencher digest to 1e5aa31 ([#126](https://github.com/higebu/dsct/issues/126))
- *(deps)* Update bencherdev/bencher digest to 3d648eb ([#128](https://github.com/higebu/dsct/issues/128))
- *(deps)* Update bencherdev/bencher digest to 4e37244 ([#129](https://github.com/higebu/dsct/issues/129))
- *(deps)* Lock file maintenance ([#131](https://github.com/higebu/dsct/issues/131))
- *(deps)* Update bencherdev/bencher digest to 1094736 ([#132](https://github.com/higebu/dsct/issues/132))
- *(deps)* Update release-plz/action digest to 6caa8d3 ([#134](https://github.com/higebu/dsct/issues/134))
- *(deps)* Update bencherdev/bencher digest to e2c5af8 ([#133](https://github.com/higebu/dsct/issues/133))
- *(deps)* Update taiki-e/install-action digest to 8cca091 ([#120](https://github.com/higebu/dsct/issues/120))
- *(deps)* Update swatinem/rust-cache digest to d1527c8 ([#135](https://github.com/higebu/dsct/issues/135))
- *(deps)* Update rust crate memmap2 to v0.9.12 ([#137](https://github.com/higebu/dsct/issues/137))
- *(deps)* Update taiki-e/install-action digest to a4d3f3f ([#138](https://github.com/higebu/dsct/issues/138))
- *(deps)* Update bencherdev/bencher digest to 768200b ([#139](https://github.com/higebu/dsct/issues/139))
- *(deps)* Update taiki-e/install-action digest to 1e29709 ([#141](https://github.com/higebu/dsct/issues/141))
- *(deps)* Update bencherdev/bencher digest to 5906f30 ([#140](https://github.com/higebu/dsct/issues/140))
- *(deps)* Update release-plz/action digest to b2baf30
- *(deps)* Update bencherdev/bencher digest to 733aafe ([#143](https://github.com/higebu/dsct/issues/143))
- *(deps)* Update taiki-e/install-action digest to 5488ac5 ([#147](https://github.com/higebu/dsct/issues/147))
- *(deps)* Update rust crate rustix to v1.1.6 ([#148](https://github.com/higebu/dsct/issues/148))
- *(deps)* Update bencherdev/bencher digest to 2538bc3 ([#146](https://github.com/higebu/dsct/issues/146))
- *(deps)* Update taiki-e/install-action digest to 86f7a0f ([#151](https://github.com/higebu/dsct/issues/151))
- *(deps)* Update bencherdev/bencher digest to b67e666 ([#150](https://github.com/higebu/dsct/issues/150))
- *(deps)* Update rust crate rusqlite to v0.41.1 ([#152](https://github.com/higebu/dsct/issues/152))
- *(deps)* Update bencherdev/bencher digest to 413bcf9 ([#153](https://github.com/higebu/dsct/issues/153))
- *(deps)* Update bencherdev/bencher digest to 24c333d ([#154](https://github.com/higebu/dsct/issues/154))
- *(deps)* Update bencherdev/bencher digest to d8bffdc ([#156](https://github.com/higebu/dsct/issues/156))
- *(deps)* Update taiki-e/install-action digest to 68a389c ([#155](https://github.com/higebu/dsct/issues/155))
- *(deps)* Update bencherdev/bencher digest to 47445a0 ([#157](https://github.com/higebu/dsct/issues/157))
- *(deps)* Update taiki-e/install-action digest to 1919c4a ([#158](https://github.com/higebu/dsct/issues/158))
- *(deps)* Update release-plz/action digest to 66b324f ([#149](https://github.com/higebu/dsct/issues/149))
- *(deps)* Update taiki-e/install-action digest to 682ce6c ([#159](https://github.com/higebu/dsct/issues/159))
- *(deps)* Update rust crate toml to v1.2.0 ([#161](https://github.com/higebu/dsct/issues/161))
- *(deps)* Update taiki-e/install-action digest to b80e2bb ([#160](https://github.com/higebu/dsct/issues/160))
- *(deps)* Update taiki-e/install-action digest to c509219 ([#162](https://github.com/higebu/dsct/issues/162))
- *(deps)* Lock file maintenance
- *(deps)* Update bencherdev/bencher digest to b7bf614
- *(deps)* Update rust crate toml to v1.2.1 ([#165](https://github.com/higebu/dsct/issues/165))
- *(deps)* Update taiki-e/install-action digest to 3a3daaf
## [0.3.0] - 2026-10-01

### 🚀 Features

- [**breaking**] Bump packet-dissector to 0.6 ([#97](https://github.com/higebu/dsct/issues/97))
- *(esp)* Accept ESN in --esp-sa and MCP esp_sa ([#99](https://github.com/higebu/dsct/issues/99))
- *(read)* Use the cross-packet state flag for parallel dissection ([#102](https://github.com/higebu/dsct/issues/102))

### 🐛 Bug Fixes

- *(fields)* Correct stale default field patterns ([#100](https://github.com/higebu/dsct/issues/100))
- *(cli)* Exit quietly when stdout is closed ([#101](https://github.com/higebu/dsct/issues/101))
- *(fields)* Check default fields of dispatched protocols against their schemas ([#104](https://github.com/higebu/dsct/issues/104))
- *(fields)* Show _name companions of every shown field by default ([#105](https://github.com/higebu/dsct/issues/105))
- *(tui)* Show stateful packets as dissected in capture order ([#106](https://github.com/higebu/dsct/issues/106))

### 📦 Dependencies

- *(deps)* Update bencherdev/bencher digest to 2d5a7d1 ([#80](https://github.com/higebu/dsct/issues/80))
- *(deps)* Update taiki-e/install-action digest to 9114bf4 ([#81](https://github.com/higebu/dsct/issues/81))
- *(deps)* Update release-plz/action digest to b8d6b54 ([#82](https://github.com/higebu/dsct/issues/82))
- *(deps)* Update taiki-e/install-action digest to 94c31af ([#85](https://github.com/higebu/dsct/issues/85))
- *(deps)* Update bencherdev/bencher digest to b97d2fc ([#84](https://github.com/higebu/dsct/issues/84))
- *(deps)* Lock file maintenance ([#86](https://github.com/higebu/dsct/issues/86))
- *(deps)* Update rust crate lru to v0.18.5 ([#89](https://github.com/higebu/dsct/issues/89))
- *(deps)* Update bencherdev/bencher digest to 2e58545 ([#88](https://github.com/higebu/dsct/issues/88))
- *(deps)* Update taiki-e/install-action digest to 7623a79 ([#87](https://github.com/higebu/dsct/issues/87))
- *(deps)* Update rust crate thiserror to v2.0.21 ([#90](https://github.com/higebu/dsct/issues/90))
- *(deps)* Update taiki-e/install-action digest to 9983c65 ([#91](https://github.com/higebu/dsct/issues/91))
- *(deps)* Update taiki-e/install-action digest to 4cef141 ([#93](https://github.com/higebu/dsct/issues/93))
- *(deps)* Update bencherdev/bencher digest to f64a2e8 ([#92](https://github.com/higebu/dsct/issues/92))
- *(deps)* Lock file maintenance ([#94](https://github.com/higebu/dsct/issues/94))
- *(deps)* Update taiki-e/install-action digest to 83ac0ad ([#96](https://github.com/higebu/dsct/issues/96))
- *(deps)* Update bencherdev/bencher digest to b06e9a0 ([#95](https://github.com/higebu/dsct/issues/95))
- *(deps)* Update bencherdev/bencher digest to dcefffa ([#98](https://github.com/higebu/dsct/issues/98))
## [0.2.15] - 2026-09-17

### 🐛 Bug Fixes

- *(esp-sa)* Strip the salt from the AES-192-GCM key
- *(ci)* Stop dist plan failing on Renovate's action pins
- *(deps)* Update rust crate lru to 0.18 ([#60](https://github.com/higebu/dsct/issues/60))
- *(deps)* Update rust crate sqlparser to 0.63.0 ([#64](https://github.com/higebu/dsct/issues/64))
- *(deps)* Update rust crate packet-dissector-pcap to 0.5.0 ([#63](https://github.com/higebu/dsct/issues/63))
- *(deps)* Update rust crate packet-dissector to 0.5.0 ([#61](https://github.com/higebu/dsct/issues/61))
- *(deps)* Update packet-dissector to 0.5.0 ([#79](https://github.com/higebu/dsct/issues/79))

### 💼 Other

- Revert "fix(deps): update rust crate packet-dissector to 0.5.0 ([#61](https://github.com/higebu/dsct/issues/61))" ([#76](https://github.com/higebu/dsct/issues/76))

### 📚 Documentation

- *(cli)* Correct the --esp-sa help text

### ⚙️ Miscellaneous Tasks

- *(renovate)* Group packet-dissector family updates ([#78](https://github.com/higebu/dsct/issues/78))

### 📦 Dependencies

- *(deps)* Update rust crate clap to v4.6.7
- *(deps)* Update rust crate assert_cmd to v2.2.2
- *(deps)* Lock file maintenance ([#70](https://github.com/higebu/dsct/issues/70))
- *(deps)* Update rust crate nix to v0.31.3
- *(deps)* Update rust crate rustix to v1.1.5 ([#72](https://github.com/higebu/dsct/issues/72))
- *(deps)* Update taiki-e/install-action digest to 76c2e64 ([#75](https://github.com/higebu/dsct/issues/75))
- *(deps)* Update release-plz/action digest to d6c5627 ([#74](https://github.com/higebu/dsct/issues/74))
- *(deps)* Update actions/create-github-app-token action to v3 ([#66](https://github.com/higebu/dsct/issues/66))
- *(deps)* Update actions/checkout action to v7 ([#65](https://github.com/higebu/dsct/issues/65))
## [0.2.14] - 2026-09-06

### 🚀 Features

- Report protocol layer and spec references, resolve dotted filter paths across containers
## [0.2.13] - 2026-09-05

### 🚀 Features

- *(deps)* Update packet-dissector to 0.4.1

### 📚 Documentation

- Trim README notes on layers, fields, tables and the index location
## [0.2.12] - 2026-09-05

### 🚀 Features

- *(mcp)* Trim tool output and fix field schema drift
- *(deps)* Update packet-dissector to 0.4.0

### 🐛 Bug Fixes

- *(mcp)* Address review findings on layers, fields and index paths
## [0.2.11] - 2026-09-03

### 🚀 Features

- Add thread pool sizing and filter parallel-safety check
- *(tui)* Parallelize filter scan with per-worker registries
- *(read)* Parallelize filter evaluation for file input
- *(mcp)* Add MCP 2026-07-28 protocol support
- *(sqlite)* Add SQLite index build and read-only query modules
- *(cli)* Add index and sql subcommands
- *(mcp)* Add dsct_query_sql tool

### 🐛 Bug Fixes

- *(read)* Align progress and serialization error semantics with sequential path
- *(esp_sa)* Use as_chunks to satisfy clippy

### 💼 Other

- Add parallel filter scan benchmark

### 📚 Documentation

- Install dsct from crates.io
- Document SQL index and query commands

### ⚡ Performance

- *(tui)* Replace filter result Vec<usize> with bitmap
- *(tui)* Fill whole words in push_set_range

### ⚙️ Miscellaneous Tasks

- Update packet-dissector crates to 0.3.3

### 📦 Dependencies

- *(deps)* Add rusqlite behind sqlite feature
## [0.2.10] - 2026-04-23

### 🚀 Features

- *(read)* Add --raw-bytes option to emit original packet bytes

### ⚙️ Miscellaneous Tasks

- *(release)* Surface dependency bumps in release PR changelog
## [0.2.8] - 2026-04-15

### 📚 Documentation

- Fix dependency boundary description in AGENTS.md
## [0.2.7] - 2026-04-13

### 🚀 Features

- Add packet analysis agent

### ⚙️ Miscellaneous Tasks

- Use GitHub App token for release-plz
## [0.2.6] - 2026-04-11

### 🚜 Refactor

- Rename leftover bask identifiers to dsct

### ⚙️ Miscellaneous Tasks

- Migrate release automation to release-plz
- Bump actions/checkout to v6 in release-plz workflow
- Inline git-cliff config into release-plz.toml
- Bump packet-dissector to 0.2.3
## [0.2.5] - 2026-04-10

### 🚀 Features

- Add Gemini CLI extension support

### 📚 Documentation

- Add OpenAI Codex CLI setup instructions
## [0.2.4] - 2026-04-09

### 🐛 Bug Fixes

- *(tui)* Reject capture file truncation in refresh

### 📚 Documentation

- *(readme)* Fix dsct read JSON sample to match serializer
- *(mcp)* Mention sample_rate in dsct_read_packets description

### 🎨 Styling

- *(field_format)* Apply cargo fmt

### 🧪 Testing

- *(field_format)* Cover format_field_to_string edge cases
- *(stats)* Add inline unit tests for remaining modules
- Add cli streaming edge case tests
- *(filter)* Add e2e tests for -f filter expressions
- *(tui)* Add memmap safety smoke tests
- *(tui)* Add unit tests to modules lacking cfg(test)
- Add error, subcommand, and output schema coverage
- *(read)* Add integration tests for field-config, progress, esp-sa

### ⚙️ Miscellaneous Tasks

- Update README.md
- Add codecov badge to README.md
- *(release)* V0.2.4
## [0.2.3] - 2026-04-07

### ⚙️ Miscellaneous Tasks

- Add all-features=true to dist-workspace.toml
- *(release)* V0.2.3
## [0.2.2] - 2026-04-07

### ⚙️ Miscellaneous Tasks

- Add support for homebrew
- *(release)* V0.2.2
## [0.1.2] - 2026-04-06

### ⚙️ Miscellaneous Tasks

- Taplo fmt
- Remove aarch64-pc-windows-msvc from targets
- *(release)* V0.1.2
## [0.1.1] - 2026-04-06

### ⚙️ Miscellaneous Tasks

- Support claude plugin
- Update README.md
- Update justfile
- *(release)* V0.1.1
## [0.1.0] - 2026-04-06

### ⚙️ Miscellaneous Tasks

- Initial commit
- Add renovate.json
- *(release)* V0.1.0

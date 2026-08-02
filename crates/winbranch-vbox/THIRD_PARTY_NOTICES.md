# Third-party notices

## `virtualbox_rs`

Parts of this façade were derived from and informed by `virtualbox_rs` 0.4.2:

- Upstream: <https://github.com/khodorovskyi/virtualbox_rs>
- Referenced revision: `0a10673` (the full revision is retained with the vendored reference source)
- License: BSD-3-Clause
- Copyright: 2024 Mykola Khodorovskyi

The complete BSD-3-Clause license text is retained in `LICENSE-BSD-3-CLAUSE` next to this notice. WinBranch substantially narrows and rewrites the upstream API, but preserves the original notice and source. The upstream crate is excluded from the Cargo workspace and is not a build or runtime dependency.

## `vbox_raw`

This crate uses the vendored `vbox_raw` 0.4.3 bindings, source revision `b31412b5a2d58d6f4c9f606664dcb475734ec977`, under LGPL-2.1 as declared by that package. The binding is fixed in `vendor/vbox_raw`; Cargo registry files are not modified.

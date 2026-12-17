# DeepNet notices

DeepNet is licensed under GPL-2.0-or-later. See LICENSE.

The portable Windows package contains command-line components of Wireshark 4.6.10 and their runtime libraries. Wireshark is copyright Gerald Combs and contributors, distributed under GPL-2.0-or-later. See licenses/Wireshark-COPYING.txt and sources/wireshark-4.6.10.tar.xz. DeepNet application sources are in sources/DeepNet-source.tar.gz.

Rust dependency names, versions, declared licenses and repository URLs are listed in licenses/Rust-dependencies.json. Available upstream license and notice files are copied into licenses/Rust. Wireshark source and dependency information is available at [wireshark.org](https://www.wireshark.org/docs/wsdg_html_chunked/ChapterLibraries.html).

Npcap is a separate dependency and is not included in this package. Obtain it from [npcap.com](https://npcap.com/#download).

The Wireshark source archive SHA256 is checked against the pinned value published in [SIGNATURES-4.6.10.txt](https://www.wireshark.org/download/SIGNATURES-4.6.10.txt). The Windows MSI is checked by SHA256 and Authenticode before extraction.

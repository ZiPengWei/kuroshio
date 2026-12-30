# Third-Party Components & Licenses

Kuroshio Desktop bundles the following independent third-party binaries/data files as external sidecar resources (no GPL code is statically linked into Kuroshio Rust or TypeScript sources):

1. **Mihomo (Clash.Meta)**
   - License: GNU General Public License v3.0 (GPL-3.0)
   - Upstream: https://github.com/MetaCubeX/mihomo
   - Integration: Invoked strictly as an independent external sidecar executable over loopback HTTP REST API.

2. **Meta Rules Dat (`geoip.dat`, `geosite.dat`, `ASN.mmdb`, `Country.mmdb`)**
   - License: GNU General Public License v3.0 (GPL-3.0)
   - Upstream: https://github.com/MetaCubeX/meta-rules-dat

3. **Wintun (`wintun.dll`, Windows only)**
   - License: GNU General Public License v2.0 (GPL-2.0) / Prebuilt driver license
   - Upstream: https://www.wintun.net/

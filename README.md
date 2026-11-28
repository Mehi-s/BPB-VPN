# BPB VPN

**One app. Multiple ways to stay connected.**

BPB brings highly customizable Cloudflare CDN connections, Psiphon, Tor, SSH and Serverless solutions together in one approachable VPN client powered by [Xray-core](https://xtls.github.io). Start with the guided setup, then choose a ready-to-use connection or fine-tune the details for your network.

> Built for networks where ordinary connections may be restricted. Results depend on your network and configuration; no method can guarantee access everywhere.

## What makes BPB different?

- **Your own Cloudflare setup:** Deploy private Workers and Pages from the app using your own Cloudflare account. The guided wizard walks you through it.
- **More than one route:** Choose VLESS, WARP, MASQUE, SSH or Serverless connections. Psiphon and Tor are also optimized, built in and can be combined with Serverless methods to bypass regular restrictions.
- **Tunable for your network:** Adjust SNI and connection IPs, TLS fingerprints, TCP fragmentation, UDP obfuscation, DNS, routing and more DPI bypassing tricks without being locked into one preset.
- **Find responsive endpoints:** Built-in **REAL** scanners help discover Cloudflare IPs and WARP/MASQUE endpoints. Results depend on your current network and selected settings.
- **Useful everyday controls:** Per-app proxying, proxy-chain imports, connection logs, configuration sharing and customizable theme.

## Get started

1. Download the latest Android APK from [Releases](https://github.com/bia-pain-bache/BPB-VPN/releases/latest).
2. Open BPB and follow the setup wizard. BPB guides deployment in the app.
3. Choose a connection and connect. Psiphon, Tor and Serverless are available without adding a Cloudflare account.

Use the **universal APK** if you are unsure which download to choose. Release notes and checksums are included with each release.

## Customize when you need to

Most users can begin with the defaults. If a connection needs adjustment, BPB brings the relevant controls together:

- Choose or scan clean IPs, endpoints, Tor bridges, and tune SNI and TLS fingerprint settings.
- Enable TCP fragmentation or UDP obfuscation where they help your network.
- Configure traffic splitting (routing), DNS, IPv4/IPv6, or proxy only selected apps.
- Import supported v2ray links or WireGuard configurations as chain proxies.
- Review live connection logs and export or share settings with others.

These are options to experiment with no guarantee. The best settings vary by ISP, location and network conditions.

## Platform

Android is the primary platform. The app also builds for **Windows (x64)**: it uses the same Flutter interface, and a bundled `bpb-core.exe` runs Xray, which creates the Wintun adapter with its routes, DNS and leak protection. Windows support is newer, so expect rough edges. Psiphon/Tor process exits and per-app proxying are Android-only for now; chain proxies work. The Windows app asks for administrator rights on launch, because creating the tunnel needs them.

### Build the Windows app

Windows binaries must be compiled on Windows (Visual Studio and Flutter). The **Release (Windows)** GitHub Actions workflow does the whole build: minifies the worker, fetches the Tor bridges and Xray geo data, builds `bpb-core.exe` with Go, builds the Flutter app, and uploads a zip. Run it from the Actions tab.

To build locally on Windows, install Flutter 3.47.7, Go 1.27+, Node.js and Visual Studio 2022 with "Desktop development with C++", then from the repo root:

```bash
(cd worker && npm install && npm run minify)
bash scripts/fetch_tor_bridges.sh
bash scripts/fetch_geo.sh
mkdir -p windows/data
cp android/app/src/main/assets/geoip.dat \
   android/app/src/main/assets/geosite.dat windows/data/
# Wintun creates the TUN adapter; bpb-core.exe loads wintun.dll from its own folder.
curl -fsSL -o wintun.zip https://www.wintun.net/builds/wintun-0.14.1.zip
powershell -NoProfile -Command 'Expand-Archive wintun.zip -DestinationPath wintun -Force'
cp wintun/wintun/bin/amd64/wintun.dll windows/data/
(cd core && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o ../windows/data/bpb-core.exe ./cmd/bpb-core)
flutter pub get
flutter build windows --release
out=build/windows/x64/runner/Release
cp windows/data/bpb-core.exe windows/data/wintun.dll "$out/"
mkdir -p "$out/data"
cp windows/data/geoip.dat windows/data/geosite.dat "$out/data/"
```

Unzip the release and run `bpb.exe` (accept the administrator prompt). The engine, `wintun.dll` and its data must stay next to the executable.

## Open source

BPB is licensed under the [GNU GPL v3.0](LICENSE). See [release notes](RELEASE_NOTES.md) for recent changes and [Issues](https://github.com/bia-pain-bache/BPB-VPN/issues) to report technical bugs or misconfigurations.

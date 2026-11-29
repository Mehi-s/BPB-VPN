import 'dart:convert';

import 'package:bpb/services/my_ip.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'mitm_ca.dart';
import 'vpn_types.dart';
import 'windows_bridge.dart';

export 'vpn_types.dart';

/// Bridge to the native core. On Android it goes through the VPN service and
/// Go core (see MainActivity.kt); on Windows it is [WindowsBridge], a
/// `bpb-core.exe` child process over a loopback control channel.
class VpnChannel {
  static const _methods = MethodChannel('bpb/core');
  static const _events = EventChannel('bpb/state');
  static Future<bool>? _supportsAppendHttpProxy;

  static bool get _isWindows =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.windows;

  static Future<bool> get supportsAppendHttpProxy {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return Future.value(false);
    }
    return _supportsAppendHttpProxy ??= _methods
        .invokeMethod<bool>('supportsAppendHttpProxy')
        .then((supported) => supported ?? false);
  }

  static Stream<VpnStateEvent> get states => _isWindows
      ? WindowsBridge.instance.states
      : _events.receiveBroadcastStream().map((e) {
          final map = Map<String, dynamic>.from(e as Map);
          final at = (map['connectedAt'] as num?)?.toInt() ?? 0;
          return VpnStateEvent(
            VpnStatus.values.byName(map['state'] as String),
            map['error'] as String?,
            at > 0 ? DateTime.fromMillisecondsSinceEpoch(at) : null,
            map['detail'] as String?,
          );
        });

  /// Asks for VPN permission if needed; true when granted.
  static Future<bool> prepare({bool vpn = true}) async {
    if (_isWindows) return true;
    return await _methods.invokeMethod<bool>('prepare', {'vpn': vpn}) ?? false;
  }

  static Future<void> start({
    required Map<String, dynamic> config,
    required String remark,
    required String perAppMode,
    required List<String> apps,
    required int mtu,
    bool appendHttpProxy = false,
    bool proxyOnly = false,
    String? exit,
    bool exitDirect = false,
    String exitRegion = '',
    String? torBridge,
    List<String> torCustomBridges = const [],
    Map<String, dynamic>? psiphonConfig,
    String? sshConfig,
    bool browserDialer = false,
    bool verifyConnection = false,
  }) {
    if (_isWindows) {
      if (exit == 'psiphon' || exit == 'tor') {
        throw UnsupportedError(
          'Psiphon and Tor exits are not available on Windows yet. '
          'Pick another exit or use a chain proxy.',
        );
      }
      if (perAppMode == 'include' && apps.isNotEmpty) {
        throw UnsupportedError(
          'Per-app include mode is not available on Windows yet; '
          'use Exclude instead.',
        );
      }
      return WindowsBridge.instance.start(
        config: config,
        remark: remark,
        mtu: mtu,
        proxyOnly: proxyOnly,
        perAppMode: perAppMode,
        apps: apps,
        sshConfig: sshConfig,
        browserDialer: browserDialer,
        verifyConnection: verifyConnection,
      );
    }
    return _methods.invokeMethod('start', {
      'config': jsonEncode(config),
      'remark': remark,
      'perAppMode': perAppMode,
      'apps': apps,
      'mtu': mtu,
      'appendHttpProxy': appendHttpProxy,
      'proxyOnly': proxyOnly,
      // Starts that exit process ("psiphon" / "tor"); null for none.
      'exit': exit,
      // The Psiphon / Tor type: the exit connects by itself, not through Xray's psiphon-in / tor-in.
      'exitDirect': exitDirect,
      // The exit's region; "" for the fastest.
      'exitRegion': exitRegion,
      // Tor type: direct, a built-in bridge transport, or custom (torCustomBridges).
      'torBridge': torBridge,
      'torCustomBridges': torCustomBridges,
      // Psiphon config fields for the mode, added to the app's psiphon_config.json (see PsiphonExit.kt).
      'psiphonConfig': psiphonConfig == null ? null : jsonEncode(psiphonConfig),
      'sshConfig': sshConfig,
      // Worker's Browser Dialer: Xray's WebSockets are opened by a WebView (see BrowserDialer.kt).
      'browserDialer': browserDialer,
      'verifyConnection': verifyConnection,
    });
  }

  /// Tests a DNS server through the native networking module. Latency is the DNS
  /// lookup time; null latency means the server failed its lookup or HTTP 204 check.
  static Future<({bool ok, double? latency})> checkDns(
    Map<String, dynamic> request,
  ) async {
    if (_isWindows) {
      final response =
          await WindowsBridge.instance.checkDns(jsonEncode(request));
      final ok = response['ok'] == true;
      final latency = response['latency'];
      return (ok: ok, latency: ok && latency is num ? latency.toDouble() : null);
    }
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      throw UnsupportedError('DNS server testing is not available here.');
    }
    final raw = await _methods.invokeMethod<String>(
      'checkDns',
      jsonEncode(request),
    );
    if (raw == null) throw StateError('DNS test returned no result.');
    final response = Map<String, dynamic>.from(jsonDecode(raw) as Map);
    final ok = response['ok'] == true;
    final latency = response['latency'];
    return (ok: ok, latency: ok && latency is num ? latency.toDouble() : null);
  }

  /// The end of Xray's log for the current/last connection.
  static Future<String> readLog({String log = 'xray'}) async => _isWindows
      ? WindowsBridge.instance.readLog(log)
      : await _methods.invokeMethod<String>('readLog', {'log': log}) ?? '';

  /// Bytes in each log ("xray", "tor", "psiphon") since the last connect.
  static Future<Map<String, int>> logSizes() async => _isWindows
      ? WindowsBridge.instance.logSizes()
      : (await _methods.invokeMapMethod<String, int>('logSizes')) ?? const {};

  static Future<void> clearLog() async {
    if (_isWindows) return WindowsBridge.instance.clearLog();
    await _methods.invokeMethod('clearLog');
  }

  /// Saves [content] as [name] and opens the share sheet so the user picks an app.
  static Future<void> shareFile({
    required String name,
    required String content,
    String title = 'Share',
  }) async {
    if (_isWindows) {
      return WindowsBridge.instance.shareFile(name: name, content: content);
    }
    await _methods.invokeMethod('shareFile', {
      'name': name,
      'content': content,
      'title': title,
    });
  }

  /// Saves [content] as [name] in Downloads (Android 7-9: a Save-as screen). Returns where
  /// it was saved, or null if the user cancelled.
  static Future<String?> saveFile({
    required String name,
    required String content,
  }) async {
    if (_isWindows) {
      return WindowsBridge.instance.saveFile(name: name, content: content);
    }
    return await _methods.invokeMethod<String>('saveFile', {
      'name': name,
      'content': content,
    });
  }

  /// Opens the system file picker and returns the chosen file's name and text, or null if cancelled.
  static Future<({String name, String content})?> pickFile() async {
    if (_isWindows) return WindowsBridge.instance.pickFile();
    final file = await _methods.invokeMapMethod<String, String>('pickFile');
    if (file == null) return null;
    return (name: file['name'] ?? '', content: file['content'] ?? '');
  }

  static Future<void> stop() async {
    if (_isWindows) return WindowsBridge.instance.stop();
    await _methods.invokeMethod('stop');
  }

  /// Starts the setup wizard's Tor with [bridges]; returns its HTTP proxy port (SetupTor.kt).
  static Future<int> startSetupTor(List<String> bridges) async {
    if (_isWindows) {
      throw StateError('Tor setup is not available on Windows yet.');
    }
    return await _methods.invokeMethod<int>('startSetupTor', {
          'bridges': bridges,
        }) ??
        0;
  }

  /// The setup wizard's Tor: bootstrap progress (0-100), whether it runs, and why it stopped.
  static Future<({int progress, bool running, String? error})>
  setupTorStatus() async {
    if (_isWindows) return (progress: 0, running: false, error: null);
    final m =
        await _methods.invokeMapMethod<String, dynamic>('setupTorStatus') ??
        const {};
    return (
      progress: (m['progress'] as int?) ?? 0,
      running: m['running'] == true,
      error: m['error'] as String?,
    );
  }

  static Future<void> stopSetupTor() async {
    if (_isWindows) return;
    await _methods.invokeMethod('stopSetupTor');
  }

  /// Starts the local ECH gateway (networking/), used when Cloudflare can't be reached directly.
  static Future<void> startEchGateway() async {
    if (_isWindows) return WindowsBridge.instance.startEchGateway();
    await _methods.invokeMethod('startEchGateway');
  }

  /// Opens [url] in the browser; false if nothing could handle it.
  static Future<bool> openUrl(String url) async {
    if (_isWindows) return WindowsBridge.instance.openUrl(url);
    try {
      return await _methods.invokeMethod<bool>('openUrl', {'url': url}) ?? false;
    } on PlatformException {
      return false;
    }
  }

  /// Domain Fronting's CA files (bpb-cert.crt / .key) are in the app's storage.
  static Future<bool> mitmCaExists() async => _isWindows
      ? WindowsBridge.instance.mitmCaExists()
      : await _methods.invokeMethod<bool>('mitmCaExists') ?? false;

  static Future<void> saveMitmCa(MitmCa ca) async {
    if (_isWindows) {
      return WindowsBridge.instance.saveMitmCa(cert: ca.cert, key: ca.key);
    }
    await _methods.invokeMethod('saveMitmCa', {'cert': ca.cert, 'key': ca.key});
  }

  /// Opens the OS CA install. On Windows, adds it to the user's trusted root
  /// store and returns the certificate path.
  static Future<String?> installMitmCa() async {
    if (_isWindows) return WindowsBridge.instance.installMitmCa();
    return _methods.invokeMethod<String>('installMitmCa');
  }

  /// Replaces Xray's geo files (geoip.dat, geosite.dat) with [files], each checked against its
  /// SHA-256 (hex) first: none is replaced unless all match. Xray uses them from its next start.
  static Future<void> saveGeoAssets(
    Map<String, ({Uint8List data, String sha256})> files,
  ) async {
    if (_isWindows) {
      return WindowsBridge.instance.saveGeoAssets(files);
    }
    await _methods.invokeMethod('saveGeoAssets', {
      'files': {
        for (final e in files.entries)
          e.key: {'data': e.value.data, 'sha256': e.value.sha256},
      },
    });
  }

  /// The cores' versions, from their own reports: Xray (e.g. 26.10.21) and
  /// the Psiphon (its core's module version) and Tor ("Tor version …") binaries; empty if unknown.
  static Future<({String xray, String psiphon, String tor})> versions() async {
    if (_isWindows) return WindowsBridge.instance.versions();
    final m =
        await _methods.invokeMapMethod<String, String>('versions') ?? const {};
    return (
      xray: m['xray'] ?? '',
      psiphon: m['psiphon'] ?? '',
      tor: m['tor'] ?? '',
    );
  }

  /// The installed app's version (from pubspec.yaml) and the machine's architecture.
  static Future<({String version, List<String> abis})> appInfo() async {
    if (_isWindows) return WindowsBridge.instance.appInfo();
    final m =
        await _methods.invokeMapMethod<String, dynamic>('appInfo') ?? const {};
    return (
      version: '${m['version'] ?? ''}',
      abis: (m['abis'] as List? ?? const []).map((e) => '$e').toList(),
    );
  }

  /// Delay in ms through the running tunnel.
  static Future<int> measureDelay() async {
    if (_isWindows) return WindowsBridge.instance.measureDelay();
    final ms = await _methods.invokeMethod<int>('measureDelay');
    return ms ?? -1;
  }

  /// Get My IP through the running tunnel.
  static Future<({String ip, String? isp})?> getMyIp(String url) async {
    if (_isWindows) {
      final geo = await WindowsBridge.instance.getMyIp(url);
      if (geo == null) return null;
      final flag = countryFlag(geo['country_code'] as String);
      final ip = geo['ip'] as String;
      final isp = geo['organization_name'] as String?;
      return (ip: '$flag $ip', isp: isp);
    }
    final geo = await _methods.invokeMapMethod<String, String>('getMyIp', {
      'url': url,
    });
    if (geo == null) return null;
    final flag = countryFlag(geo['country_code'] as String);
    final ip = geo['ip'] as String;
    final isp = geo['organization_name'];
    return (ip: '$flag $ip', isp: isp);
  }

  /// The SSH exit's server key (SHA256:…), pinned or learned on its first connection; "" if none.
  static Future<String> sshHostKey() async => _isWindows
      ? WindowsBridge.instance.sshHostKey()
      : await _methods.invokeMethod<String>('sshHostKey') ?? '';

  /// Proxied traffic: bytes in the last second and since connecting.
  static Future<({int up, int down, int totalUp, int totalDown})>
  traffic() async {
    if (_isWindows) {
      final m = await WindowsBridge.instance.traffic();
      return (
        up: m['proxyUp'] ?? 0,
        down: m['proxyDown'] ?? 0,
        totalUp: m['proxyUpTotal'] ?? 0,
        totalDown: m['proxyDownTotal'] ?? 0,
      );
    }
    final m = await _methods.invokeMapMethod<String, int>('trafficStats');
    return (
      up: m?['proxyUp'] ?? 0,
      down: m?['proxyDown'] ?? 0,
      totalUp: m?['proxyUpTotal'] ?? 0,
      totalDown: m?['proxyDownTotal'] ?? 0,
    );
  }

  /// "chrome.exe" -> "Chrome": the process name is the Windows identifier.
  static String _windowsProcessLabel(String name) {
    final base = name.toLowerCase().endsWith('.exe')
        ? name.substring(0, name.length - 4)
        : name;
    if (base.isEmpty) return name;
    return base[0].toUpperCase() + base.substring(1);
  }

  static Future<List<InstalledApp>> installedApps() async {
    if (_isWindows) {
      final list = await WindowsBridge.instance.listProcesses();
      return [
        for (final m in list)
          if ((m['name'] as String? ?? '').isNotEmpty)
            InstalledApp(
              m['name'] as String,
              _windowsProcessLabel(m['name'] as String),
              m['system'] as bool? ?? false,
              null,
            ),
      ];
    }
    final list =
        await _methods.invokeListMethod<Map>('installedApps') ?? const [];
    return list
        .map(
          (m) => InstalledApp(
            m['package'] as String,
            m['label'] as String,
            m['system'] as bool? ?? false,
            m['icon'] as Uint8List?,
          ),
        )
        .toList();
  }
}

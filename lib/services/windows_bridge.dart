import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'vpn_types.dart';

/// Talks to `bpb-core.exe`, the native Windows engine (core/cmd/bpb-core).
///
/// The app is the control server: it binds a loopback socket, starts the core with
/// that address and a one-time token, and the core dials back and authenticates.
/// Requests and responses are newline-delimited JSON; the core also pushes `state`
/// and `scan` events down the same connection. The reverse direction means no
/// listening port stays open and the core dies with the app.
///
/// Creating the Wintun adapter and its routes/DNS/WFP filters needs administrator
/// rights, which the packaged app requests in windows/runner/runner.exe.manifest.
class WindowsBridge {
  WindowsBridge._();
  static final WindowsBridge instance = WindowsBridge._();

  static const _protocol = 1;

  /// Keep in sync with `version:` in pubspec.yaml (shown in About).
  static const _appVersion = '1.3.2';

  /// The delay probe, matching CoreManager.DEFAULT_TEST_URL on Android.
  static const _delayUrl = 'https://www.gstatic.com/generate_204';

  final _states = StreamController<VpnStateEvent>.broadcast();
  final _scanner = StreamController<Map<String, dynamic>>.broadcast();
  final Map<int, Completer<dynamic>> _pending = {};

  Process? _proc;
  Socket? _socket;
  StreamSubscription<String>? _stderrSub;
  StreamSubscription<List<int>>? _stdoutSub;
  Future<void>? _startFuture;
  int _nextId = 1;
  bool _closed = true;
  String? _exitReason;
  VpnStatus _lastState = VpnStatus.disconnected;
  String? _coreVersion;

  Stream<VpnStateEvent> get states => _states.stream;

  /// Raw scanner events (see ScannerChannel), decoded by the caller.
  Stream<Map<String, dynamic>> get scannerEvents => _scanner.stream;

  String? get coreVersion => _coreVersion;

  // --- paths ---

  String get _sep => Platform.pathSeparator;
  String get _exeDir => File(Platform.resolvedExecutable).parent.path;
  String get _dataDir {
    final override = Platform.environment['BPB_DATA'];
    if (override != null && override.isNotEmpty) return override;
    return '$_exeDir${_sep}data';
  }
  String get _corePath {
    final override = Platform.environment['BPB_CORE'];
    if (override != null && override.isNotEmpty) return override;
    return '$_exeDir${_sep}bpb-core.exe';
  }

  /// Whether the native engine is present next to the app.
  bool get available => File(_corePath).existsSync();

  // --- process / connection ---

  Future<void> _ensureStarted() async {
    if (_socket != null) return;
    final future = _startFuture ??= _start();
    try {
      await future;
    } catch (_) {
      _startFuture = null;
      rethrow;
    }
  }

  Future<void> _start() async {
    _closed = false;
    _exitReason = null;
    final core = _corePath;
    if (!File(core).existsSync()) {
      _closed = true;
      throw StateError(
        'bpb-core.exe was not found next to the app ($core). '
        'Reinstall BPB from the Windows build.',
      );
    }

    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final token = _randomToken();
    final errors = StringBuffer();

    final Process proc;
    try {
      proc = await Process.start(
        core,
        [
          '--addr',
          '127.0.0.1:${server.port}',
          '--token',
          token,
          '--data-dir',
          _dataDir,
        ],
        workingDirectory: _exeDir,
      );
    } catch (_) {
      await server.close();
      _closed = true;
      rethrow;
    }
    _proc = proc;
    _stdoutSub = proc.stdout.listen((_) {});
    _stderrSub = proc.stderr.transform(utf8.decoder).listen(errors.write);
    proc.exitCode.then((code) {
      _exitReason ??= 'The VPN core exited unexpectedly (code $code).';
      _onClosed();
    });

    final Socket socket;
    try {
      socket = await server.first.timeout(const Duration(seconds: 25));
    } on TimeoutException {
      proc.kill();
      _closed = true;
      throw StateError(
        'The VPN core did not start. ${errors.toString().trim()}'.trim(),
      );
    } finally {
      await server.close();
    }

    _socket = socket;
    socket.setOption(SocketOption.tcpNoDelay, true);
    final lines = socket
        .cast<List<int>>()
        .transform(utf8.decoder)
        .transform(const LineSplitter());
    final iterator = StreamIterator<String>(lines);

    try {
      if (!await iterator.moveNext().timeout(const Duration(seconds: 10))) {
        throw StateError('The VPN core closed the connection during setup.');
      }
      final hello = jsonDecode(iterator.current) as Map<String, dynamic>;
      if (hello['event'] != 'hello' || hello['token'] != token) {
        throw StateError('The VPN core failed the handshake.');
      }
      if ((hello['protocol'] as num?)?.toInt() != _protocol) {
        throw StateError(
          'bpb-core.exe is not compatible with this app (protocol '
          '${hello['protocol']}). Reinstall BPB.',
        );
      }
      _coreVersion = hello['version'] as String?;
    } catch (_) {
      await socket.close();
      proc.kill();
      _closed = true;
      _socket = null;
      rethrow;
    }

    _lastState = VpnStatus.disconnected;
    unawaited(_readLoop(iterator));
  }

  Future<void> _readLoop(StreamIterator<String> iterator) async {
    try {
      while (await iterator.moveNext()) {
        final line = iterator.current;
        if (line.isEmpty) continue;
        Map<String, dynamic> msg;
        try {
          msg = jsonDecode(line) as Map<String, dynamic>;
        } catch (_) {
          continue;
        }
        final id = msg['id'];
        if (id is num) {
          final completer = _pending.remove(id.toInt());
          if (completer == null || completer.isCompleted) continue;
          final error = msg['error'];
          if (error is String) {
            completer.completeError(StateError(error));
          } else {
            completer.complete(msg['result']);
          }
          continue;
        }
        switch (msg['event']) {
          case 'state':
            final status = VpnStatus.values.asNameMap()[msg['state']] ??
                VpnStatus.disconnected;
            _lastState = status;
            final at = (msg['connectedAt'] as num?)?.toInt() ?? 0;
            _states.add(VpnStateEvent(
              status,
              msg['error'] as String?,
              at > 0 ? DateTime.fromMillisecondsSinceEpoch(at) : null,
              msg['detail'] as String?,
            ));
          case 'scan':
            final data = msg['data'];
            if (data is Map) {
              _scanner.add(Map<String, dynamic>.from(data));
            }
        }
      }
    } catch (_) {
      // A reset connection is handled like a clean close.
    } finally {
      await iterator.cancel();
      _onClosed();
    }
  }

  void _onClosed() {
    if (_closed) return;
    _closed = true;
    final socket = _socket;
    _socket = null;
    _startFuture = null;
    for (final completer in _pending.values) {
      if (!completer.isCompleted) {
        completer.completeError(
          StateError(_exitReason ?? 'The VPN core stopped.'),
        );
      }
    }
    _pending.clear();
    final proc = _proc;
    _proc = null;
    _stderrSub?.cancel();
    _stdoutSub?.cancel();
    _stderrSub = null;
    _stdoutSub = null;
    socket?.destroy();
    proc?.kill();
    if (_lastState != VpnStatus.disconnected) {
      _lastState = VpnStatus.disconnected;
      _states.add(VpnStateEvent(
        VpnStatus.disconnected,
        _exitReason,
        null,
        null,
      ));
    }
  }

  Future<dynamic> _request(
    String method, [
    Map<String, dynamic>? params,
    Duration timeout = const Duration(seconds: 60),
  ]) async {
    await _ensureStarted();
    final id = _nextId++;
    final completer = Completer<dynamic>();
    _pending[id] = completer;
    try {
      _socket!.writeln(jsonEncode({
        'id': id,
        'method': method,
        'params': params ?? const <String, dynamic>{},
      }));
    } catch (e) {
      _pending.remove(id);
      rethrow;
    }
    try {
      return await completer.future.timeout(timeout);
    } on TimeoutException {
      _pending.remove(id);
      throw StateError('The VPN core did not answer "$method" in time.');
    }
  }

  static String _randomToken() {
    final random = Random.secure();
    final bytes = List<int>.generate(24, (_) => random.nextInt(256));
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  // --- connection control ---

  Future<void> start({
    required Map<String, dynamic> config,
    required String remark,
    required int mtu,
    required bool proxyOnly,
    required String perAppMode,
    required List<String> apps,
    String? sshConfig,
    bool browserDialer = false,
    bool verifyConnection = false,
  }) async {
    await _request(
      'start',
      {
        'config': jsonEncode(config),
        'remark': remark,
        'mtu': mtu,
        'proxyOnly': proxyOnly,
        'perAppMode': perAppMode,
        'apps': apps,
        'sshConfig': sshConfig,
        'browserDialer': browserDialer,
        'verifyConnection': verifyConnection,
      },
      const Duration(minutes: 3),
    );
  }

  Future<void> stop() => _request('stop');

  /// Running processes, one per executable name: {name, path, system}.
  Future<List<Map<String, dynamic>>> listProcesses() async {
    final list =
        await _request(
              'listProcesses',
              null,
              const Duration(seconds: 30),
            )
            as List? ??
        const [];
    return [for (final m in list) Map<String, dynamic>.from(m as Map)];
  }

  Future<void> shutdown() async {
    if (_socket == null) return;
    try {
      await _request('shutdown', null, const Duration(seconds: 5));
    } catch (_) {
      // Already gone.
    }
    _onClosed();
  }

  Future<Map<String, int>> traffic() async {
    final m = (await _request('traffic')) as Map? ?? const {};
    int at(String key) => (m[key] as num?)?.toInt() ?? 0;
    return {
      'proxyUp': at('proxyUp'),
      'proxyDown': at('proxyDown'),
      'proxyUpTotal': at('proxyUpTotal'),
      'proxyDownTotal': at('proxyDownTotal'),
    };
  }

  Future<int> measureDelay() async {
    final ms = await _request('measureDelay', {'url': _delayUrl});
    return (ms as num?)?.toInt() ?? -1;
  }

  Future<Map<String, dynamic>?> getMyIp(String url) async {
    final m = await _request('getMyIp', {'url': url});
    return m == null ? null : Map<String, dynamic>.from(m as Map);
  }

  Future<String> sshHostKey() async => (await _request('sshHostKey')) as String? ?? '';

  Future<String> readLog(String log) async =>
      (await _request('readLog', {'log': log})) as String? ?? '';

  Future<Map<String, int>> logSizes() async {
    final m = (await _request('logSizes')) as Map? ?? const {};
    return {
      for (final e in m.entries) '${e.key}': (e.value as num?)?.toInt() ?? 0,
    };
  }

  Future<void> clearLog() => _request('clearLog');

  Future<({String xray, String psiphon, String tor})> versions() async {
    final m = (await _request('versions')) as Map? ?? const {};
    return (
      xray: '${m['xray'] ?? ''}',
      psiphon: '${m['psiphon'] ?? ''}',
      tor: '${m['tor'] ?? ''}',
    );
  }

  Future<Map<String, dynamic>> checkDns(String requestJson) async {
    final m = await _request('checkDns', {'request': requestJson});
    return Map<String, dynamic>.from(m as Map);
  }

  Future<void> saveGeoAssets(
    Map<String, ({Uint8List data, String sha256})> files,
  ) => _request('saveGeoAssets', {
        'files': {
          for (final e in files.entries)
            e.key: {
              'data': base64Encode(e.value.data),
              'sha256': e.value.sha256,
            },
        },
      });

  Future<void> startEchGateway() => _request('startEchGateway');

  // --- scanner ---

  Future<String> geoIPCidrs() async =>
      (await _request('geoIPCidrs', {'code': 'cloudflare'})) as String? ?? '';

  Future<void> scanStart(Map<String, dynamic> config) =>
      _request('scanStart', {'config': jsonEncode(config)});

  Future<void> scanPause() => _request('scanPause');
  Future<void> scanResume() => _request('scanResume');
  Future<void> scanStop() => _request('scanStop');

  // --- app info ---

  Future<({String version, List<String> abis})> appInfo() async => (
        version: _appVersion,
        abis: const ['x86_64'],
      );

  Future<List<InstalledApp>> installedApps() async => const [];

  // --- MITM CA (domain fronting) ---

  String get _certPath => '$_dataDir${_sep}bpb-cert.crt';
  String get _keyPath => '$_dataDir${_sep}bpb-cert.key';

  Future<bool> mitmCaExists() async => File(_certPath).exists();

  Future<void> saveMitmCa({required String cert, required String key}) async {
    await Directory(_dataDir).create(recursive: true);
    await File(_certPath).writeAsString(cert);
    await File(_keyPath).writeAsString(key);
  }

  /// Installs the app's CA into the current user's trusted root store, where
  /// browsers find it for Serverless → Domain Fronting.
  Future<String?> installMitmCa() async {
    if (!await File(_certPath).exists()) return null;
    try {
      await Process.run('certutil', ['-addstore', '-user', 'Root', _certPath]);
    } catch (_) {
      return null;
    }
    return _certPath;
  }

  // --- files, URLs ---

  Future<bool> openUrl(String url) async {
    try {
      final res = await Process.run(
        'rundll32',
        ['url.dll,FileProtocolHandler', url],
      );
      return res.exitCode == 0;
    } catch (_) {
      return false;
    }
  }

  /// Saves [content] under [name] with a Save-as dialog; returns the path, or null.
  Future<String?> saveFile({
    required String name,
    required String content,
  }) async {
    final tmp = File(
      '${Directory.systemTemp.path}${_sep}bpb-save-'
      '${DateTime.now().microsecondsSinceEpoch}',
    );
    await tmp.writeAsString(content);
    const script = r'''
Add-Type -AssemblyName System.Windows.Forms | Out-Null
$d = New-Object System.Windows.Forms.SaveFileDialog
$d.FileName = $env:BPB_SAVE_NAME
$d.Filter = 'JSON (*.json)|*.json|All files (*.*)|*.*'
if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
  Copy-Item -LiteralPath $env:BPB_SAVE_SRC -Destination $d.FileName -Force
  Write-Output $d.FileName
}
''';
    try {
      final res = await Process.run(
        'powershell',
        ['-NoProfile', '-STA', '-Command', script],
        environment: {
          ...Platform.environment,
          'BPB_SAVE_SRC': tmp.path,
          'BPB_SAVE_NAME': name,
        },
        stdoutEncoding: utf8,
      );
      final path = (res.stdout as String).trim();
      return path.isEmpty ? null : path;
    } finally {
      await tmp.delete().catchError((_) => tmp);
    }
  }

  /// Saves [content] like [saveFile] and reveals it in Explorer.
  Future<void> shareFile({
    required String name,
    required String content,
  }) async {
    final path = await saveFile(name: name, content: content);
    if (path == null) return;
    try {
      await Process.run('explorer', ['/select,$path']);
    } catch (_) {
      // Explorer missing is harmless.
    }
  }

  /// Opens a file dialog and returns its name and text, or null if cancelled.
  Future<({String name, String content})?> pickFile() async {
    const script = r'''
Add-Type -AssemblyName System.Windows.Forms | Out-Null
$d = New-Object System.Windows.Forms.OpenFileDialog
$d.Filter = 'JSON (*.json)|*.json|All files (*.*)|*.*'
$d.CheckFileExists = $true
if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
  $bytes = [System.IO.File]::ReadAllBytes($d.FileName)
  [pscustomobject]@{
    name = [System.IO.Path]::GetFileName($d.FileName)
    content = [System.Text.Encoding]::UTF8.GetString($bytes)
  } | ConvertTo-Json -Compress
}
''';
    try {
      final res = await Process.run(
        'powershell',
        ['-NoProfile', '-STA', '-Command', script],
        stdoutEncoding: utf8,
      );
      final out = (res.stdout as String).trim();
      if (out.isEmpty) return null;
      final map = jsonDecode(out) as Map<String, dynamic>;
      return (
        name: '${map['name'] ?? ''}',
        content: '${map['content'] ?? ''}',
      );
    } catch (_) {
      return null;
    }
  }
}

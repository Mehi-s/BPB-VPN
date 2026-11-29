import 'dart:io' show Platform;

import 'package:flutter/material.dart';
import 'package:material_symbols_icons/symbols.dart';

import '../services/vpn_channel.dart';
import '../models/settings.dart';
import '../state/app_state.dart';

class PerAppPage extends StatefulWidget {
  const PerAppPage({super.key});

  @override
  State<PerAppPage> createState() => _PerAppPageState();
}

class _PerAppPageState extends State<PerAppPage> {
  late Future<List<InstalledApp>> _apps = VpnChannel.installedApps();
  final _manual = TextEditingController();
  String _query = '';
  bool _showSystem = true;

  bool get _isWindows => Platform.isWindows;

  @override
  void dispose() {
    _manual.dispose();
    super.dispose();
  }

  void _refresh() => setState(() => _apps = VpnChannel.installedApps());

  static String _label(String name) {
    final base = name.toLowerCase().endsWith('.exe')
        ? name.substring(0, name.length - 4)
        : name;
    return base.isEmpty ? name : base[0].toUpperCase() + base.substring(1);
  }

  @override
  Widget build(BuildContext context) {
    final state = AppScope.of(context);
    final stored = state.device.perAppMode;
    // Windows routes excluded processes to the direct outbound; include needs a
    // rule fallthrough Xray doesn't have.
    final mode = _isWindows && stored == PerAppMode.include
        ? PerAppMode.off
        : stored;
    final selected = state.device.perAppApps.toSet();

    void toggle(String pkg, bool on) {
      final next = {...selected};
      on ? next.add(pkg) : next.remove(pkg);
      state.write('device.perAppProxy.apps', next.toList());
    }

    Future<void> addManual() async {
      final raw = _manual.text.trim();
      if (raw.isEmpty) return;
      var name = raw;
      try {
        // Xray compares process names case-sensitively, so prefer the casing
        // the running process reported.
        for (final app in await _apps) {
          if (app.packageName.toLowerCase() == raw.toLowerCase()) {
            name = app.packageName;
            break;
          }
        }
      } catch (_) {
        // The list failed; add the typed name as-is.
      }
      toggle(name, true);
      _manual.clear();
    }

    return Scaffold(
      appBar: AppBar(
        title: const Text('Per-app proxy'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            icon: const Icon(Symbols.refresh_rounded),
            onPressed: _refresh,
          ),
          IconButton(
            tooltip: _showSystem ? 'Hide system apps' : 'Show system apps',
            icon: Icon(
              _showSystem
                  ? (_isWindows
                        ? Symbols.desktop_windows_rounded
                        : Symbols.android_rounded)
                  : Symbols.apps_rounded,
            ),
            onPressed: () => setState(() => _showSystem = !_showSystem),
          ),
        ],
      ),
      body: Column(
        spacing: 10,
        children: [
          if (_isWindows && stored == PerAppMode.include)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
              child: Text(
                'Include mode is Android-only. On Windows use '
                '"Exclude selected apps".',
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
            child: DropdownMenu<PerAppMode>(
              initialSelection: mode,
              expandedInsets: EdgeInsets.zero,
              dropdownMenuEntries: [
                const DropdownMenuEntry(
                  value: PerAppMode.off,
                  label: 'Proxy all apps',
                ),
                if (!_isWindows)
                  const DropdownMenuEntry(
                    value: PerAppMode.include,
                    label: 'Proxy selected apps',
                  ),
                const DropdownMenuEntry(
                  value: PerAppMode.exclude,
                  label: 'Exclude selected apps',
                ),
              ],
              onSelected: (v) {
                if (v != null) state.write('device.perAppProxy.mode', v.name);
              },
            ),
          ),
          if (_isWindows)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16),
              child: Text(
                'Windows matches running processes by name. Start an app to '
                'see it here, or add its .exe name.',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
          if (_isWindows)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16),
              child: Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _manual,
                      decoration: const InputDecoration(
                        hintText: 'Add process, e.g. game.exe',
                        isDense: true,
                      ),
                      onSubmitted: (_) => addManual(),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton.filledTonal(
                    tooltip: 'Add process',
                    onPressed: addManual,
                    icon: const Icon(Symbols.add_rounded),
                  ),
                ],
              ),
            ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16),
            child: TextField(
              decoration: const InputDecoration(
                prefixIcon: Icon(Symbols.search_rounded),
                hintText: 'Search apps',
                isDense: true,
              ),
              onChanged: (v) => setState(() => _query = v.toLowerCase()),
            ),
          ),
          const SizedBox(height: 8),
          Expanded(
            child: FutureBuilder<List<InstalledApp>>(
              future: _apps,
              builder: (context, snapshot) {
                if (snapshot.hasError) {
                  return Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text('Could not list apps: ${snapshot.error}'),
                        const SizedBox(height: 8),
                        TextButton(
                          onPressed: _refresh,
                          child: const Text('Retry'),
                        ),
                      ],
                    ),
                  );
                }
                if (!snapshot.hasData) {
                  return const Center(child: CircularProgressIndicator());
                }
                // Selected names that are not running still need a row so they
                // can be unchecked.
                final all = [...snapshot.data!];
                final known = {
                  for (final a in all) a.packageName.toLowerCase(),
                };
                for (final name in selected) {
                  if (!known.contains(name.toLowerCase())) {
                    all.add(InstalledApp(name, _label(name), false, null));
                  }
                }
                final apps =
                    all
                        .where(
                          (a) =>
                              _showSystem ||
                              !a.isSystem ||
                              selected.contains(a.packageName),
                        )
                        .where(
                          (a) =>
                              _query.isEmpty ||
                              a.label.toLowerCase().contains(_query) ||
                              a.packageName.toLowerCase().contains(_query),
                        )
                        .toList()
                      // Selected apps first.
                      ..sort((a, b) {
                        final sa = selected.contains(a.packageName) ? 0 : 1;
                        final sb = selected.contains(b.packageName) ? 0 : 1;
                        return sa != sb
                            ? sa - sb
                            : a.label.toLowerCase().compareTo(
                                b.label.toLowerCase(),
                              );
                      });
                if (apps.isEmpty) {
                  return Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          _isWindows
                              ? 'No running apps found.'
                              : 'No apps found.',
                        ),
                        const SizedBox(height: 8),
                        TextButton(
                          onPressed: _refresh,
                          child: const Text('Refresh'),
                        ),
                      ],
                    ),
                  );
                }
                return Opacity(
                  opacity: mode == PerAppMode.off ? 0.5 : 1,
                  child: ListView.builder(
                    itemCount: apps.length,
                    itemBuilder: (context, i) {
                      final app = apps[i];
                      return CheckboxListTile(
                        secondary: app.icon == null
                            ? Icon(
                                _isWindows
                                    ? Symbols.desktop_windows_rounded
                                    : Symbols.android_rounded,
                                size: 40,
                              )
                            : Image.memory(
                                app.icon!,
                                width: 40,
                                height: 40,
                                gaplessPlayback: true,
                              ),
                        title: Text(app.label),
                        subtitle: Text(
                          app.packageName,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        value: selected.contains(app.packageName),
                        onChanged: mode == PerAppMode.off
                            ? null
                            : (v) => toggle(app.packageName, v ?? false),
                      );
                    },
                  ),
                );
              },
            ),
          ),
        ],
      ),
    );
  }
}

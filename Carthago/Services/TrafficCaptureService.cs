// File: Services/TrafficCaptureService.cs
// SPDX-License-Identifier: MIT

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Carthago.Capture;
using Carthago.Contracts;
using Carthago.Models;
using Carthago.Services.Benchmarking;
using Carthago.Services.Geo;
using Carthago.Telemetry; // OtelMetrics.CountRuleHit
using SharpPcap;

namespace Carthago.Services
{
    /// <summary>
    /// Capture + background enrichment (WHOIS/AbuseIPDB) + RuleEngine pipeline.
    /// Supports SharpPcap (default) and ETW capture backends.
    /// UI delivery uses a bounded Channel&lt;T&gt; for predictable latency and no memory bloat.
    /// </summary>
    public sealed class TrafficCaptureService : IDisposable
    {
        // ===== Public events
        public event Action<TrafficRecord>? TrafficRecordReceived;
        /// <summary>UI-only coalescing hook; independent of detection and record delivery.</summary>
        public event Action<IReadOnlyList<TrafficRecord>>? TrafficBatchReceived;
        public event Action<DetectionEvent>? DetectionEventRaised;
        public event Action<StatsSnapshot>? StatsUpdated;
        public event Action<Exception>? CaptureFailed;

        // ===== Capture device or source
        private readonly object _lifecycleLock = new();
        private readonly object _captureTransitionGate = new();
        private WindowsCaptureReservation? _captureReservation;
        private bool _captureCleanupFailed;
        private ILiveDevice? _device;
        private CaptureInterfaceContext? _pcapInterfaceContext;
        private NpcapParserDiagnostics? _npcapParserDiagnostics;
        private NpcapCallbackSession? _npcapCallbacks;
        private NpcapFilterGeneration? _npcapFilterGeneration;
        internal NpcapFilterGeneration? ActiveNpcapFilterGeneration
        {
            get { lock (_lifecycleLock) return _npcapFilterGeneration; }
        }
        private PacketArrivalEventHandler? _npcapPacketHandler;
        // On unconfirmed drain, keep the old source and token alive and never reuse it.
        private (ILiveDevice Device, CancellationTokenSource? Run)? _quarantinedNpcap;
        private NpcapNativeReleaseOutcome? _lastNpcapNativeRelease;
        internal NpcapNativeReleaseOutcome? LastNpcapNativeRelease
        {
            get { lock (_lifecycleLock) return _lastNpcapNativeRelease; }
        }
        private NpcapCallbackSnapshot? _lastNpcapCallbackStop;
        internal NpcapCallbackSnapshot? LastNpcapCallbackStop
        {
            get { lock (_lifecycleLock) return _lastNpcapCallbackStop; }
        }
        private ICaptureSource? _captureSource;
        private CancellationTokenSource? _runCts;
        private DnsConnectionEnrichment? _dnsConnections;
        private TlsConnectionEnrichment? _tlsConnections;
        private ObservedAssetRegistry _observedAssets = new();
        private readonly AssetHistoryStore _assetHistory = new();
        internal AssetHistorySnapshot GetAssetHistory() => _assetHistory.Read();
        internal string? AssetHistorySaveError => _assetHistory.LastSaveError;

        internal ObservedAssetSessionSnapshot GetObservedAssetSession()
        {
            ObservedAssetRegistry registry;
            lock (_lifecycleLock) registry = _observedAssets;
            return new(registry.SessionId, registry.SessionStartedUtc, registry.Snapshot(), registry.Communications.Snapshot());
        }

        internal IReadOnlyList<ObservedAssetRow> GetObservedAssets() => GetObservedAssetSession().Rows;
        private int _disposed;
        private readonly TaskCompletionSource _cleanupCompletion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _manualLookupGate = new();
        private int _manualLookupUsers;
        private TaskCompletionSource? _manualLookupDrained;

        /// <summary>Completion of managed service cleanup after Dispose is requested.
        /// A fault means cleanup failed or ownership was retained; caller cancellation does not stop cleanup.
        /// This does not certify external process, native reservation or desktop application shutdown.</summary>
        public Task CleanupCompletion => _cleanupCompletion.Task;
        private string? _lastCaptureError;

        public string? LastCaptureError => Volatile.Read(ref _lastCaptureError);

        // ETW emits traffic records rather than raw packets. Route those records
        // through the same enrichment/detection path as Npcap packets.
        private Channel<TrafficRecord>? _etwChannel;
        private Task? _etwReaderTask;
        private Task? _etwCaptureTask;

        private readonly CancellationTokenSource _serviceCts = new();
        private readonly PacketHandler _packetHandler = new();

        private const int UiBatchSize = 100;
        private const int UiQueueCapacity = 5000;
        internal const int EnrichmentQueueCapacity = 4096;
        private const int EnrichmentWorkerCount = 4;

        internal sealed record EnrichmentWork(TrafficRecord Record, CancellationToken RunToken, long EnqueuedAt);
        private readonly EnrichmentWorkerHealth _workerHealth = new();
        private readonly EnrichmentCoverageHealth _coverageHealth = new();

        private readonly Channel<CaptureSessionRecord<TrafficRecord>> _uiChannel =
            Channel.CreateBounded<CaptureSessionRecord<TrafficRecord>>(new BoundedChannelOptions(UiQueueCapacity)
            {
                FullMode = BoundedChannelFullMode.Wait,
                SingleReader = true,
                SingleWriter = false
            });

        private readonly Channel<EnrichmentWork> _enrichmentChannel = CreateEnrichmentChannel();

        internal static Channel<EnrichmentWork> CreateEnrichmentChannel() =>
            Channel.CreateBounded<EnrichmentWork>(new BoundedChannelOptions(EnrichmentQueueCapacity)
            {
                FullMode = BoundedChannelFullMode.Wait,
                SingleReader = false,
                SingleWriter = false
            });

        private readonly Task[] _enrichmentWorkers = new Task[EnrichmentWorkerCount];
        private readonly Task _uiReaderTask;
        private readonly TimeSpan _maintenanceInterval = TimeSpan.FromMinutes(2);
        private Timer? _maintenanceTimer;

        // ===== Stats
        private long _packetsCaptured;
        private long _packetsParsedOk;
        private long _packetsParseErrors;
        private long _npcapPostParseErrors;
        private long _packetsDroppedByQueue;
        private long _ruleEventsRaised;
        private long _whoisEnriched;
        private long _reputationEnriched;
        private long _enrichmentFallbacks;
        private readonly EnrichmentProviderHealth _providerHealth = new();
        private readonly SemaphoreSlim _vpnLimiter = new(4, 4);
        private static readonly TimeSpan RemoteLookupBudget = TimeSpan.FromSeconds(3);
        private long _uiRecordsDelivered;
        private long _uiBatchesDelivered;
        private long _uiBatchMaxDurationMs;
        private long _uiBatchLastDurationMs;
        private long _uiOldestBatchWaitMs;
        private long _uiDispatcherWaitMs;
        private long _uiMaxDispatcherWaitMs;
        private long _uiSubscriberBatchMs;
        private long _uiSkippedCanceled;
        private readonly Timer? _uiDiagnosticsTimer;
        private readonly string? _uiDiagnosticsPath;
        private int _uiDiagnosticsWriting;
        private long _captureStartedTicks;
        private long _lastCapturedTicks;
        private long _lastUiDeliveredTicks;
        private long _capturedAtStart;
        private long _deliveredAtStart;
        private long _droppedAtStart;
        private long _parsedAtStart;
        private long _parseErrorsAtStart;

        // ===== Filters / UI
        private string? _currentFilter;
        private IPAddress? _activeLanHost;
        private readonly Dispatcher _dispatcher;
        private readonly bool _headless;
        private readonly BlacklistService? _blacklistService;
        private readonly GeoIpService _geoIpService = new();
        private readonly object _geoIpLock = new();

        // ===== WHOIS + Reputation
        private const int WHOIS_CONCURRENCY = 4;
        private const int REPUTATION_CONCURRENCY = 4;
        private readonly SemaphoreSlim _whoisLimiter = new(WHOIS_CONCURRENCY, WHOIS_CONCURRENCY);
        private readonly SemaphoreSlim _reputationLimiter = new(REPUTATION_CONCURRENCY, REPUTATION_CONCURRENCY);

        // In-memory caches with TTL + inflight coalescing
        private readonly ConcurrentDictionary<string, CacheEntry<WhoisInfo>> _whoisCache = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<string, CacheEntry<ReputationInfo>> _reputationCache = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<string, Lazy<Task<WhoisInfo?>>> _whoisInflight = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<string, Lazy<Task<ReputationInfo?>>> _reputationInflight = new(StringComparer.Ordinal);

        // TTLs
        private static readonly TimeSpan WhoisTtl = TimeSpan.FromDays(7);
        private static readonly TimeSpan ReputationTtl = TimeSpan.FromHours(12);

        // AbuseIPDB client
        private AbuseIpdbClient? _abuseClient;
        private readonly object _abuseClientLock = new();
        private string? _abuseKeyMutable;

        public string? AbuseIpDbApiKey
        {
            get => _abuseKeyMutable ?? Environment.GetEnvironmentVariable("ABUSEIPDB_API_KEY");
            set
            {
                _abuseKeyMutable = value;
                lock (_abuseClientLock)
                {
                    _abuseClient?.Dispose();
                    _abuseClient = null;
                }
            }
        }

        // ----- Constructors -----
        public TrafficCaptureService()
            : this(null, Application.Current?.Dispatcher ?? Dispatcher.CurrentDispatcher)
        {
        }

        public TrafficCaptureService(BlacklistService? blacklistService, Dispatcher dispatcher, bool headless = false)
        {
            _blacklistService = blacklistService;
            _headless = headless;
            _dispatcher = dispatcher ?? (Application.Current?.Dispatcher ?? Dispatcher.CurrentDispatcher);

            // Explicit opt-in; no filesystem writes in normal monitoring sessions.
            _uiDiagnosticsPath = Environment.GetEnvironmentVariable("CARTHAGO_UI_DIAG_PATH");
            if (!headless && !string.IsNullOrWhiteSpace(_uiDiagnosticsPath))
                _uiDiagnosticsTimer = new Timer(_ => WriteUiDiagnostics(), null,
                    TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));

            _uiReaderTask = headless ? Task.CompletedTask : Task.Run(UiChannelReaderLoop);
            CaptureTaskFailureObserver.Observe(_uiReaderTask, HandleUiDrainFailure);
            for (int i = 0; i < _enrichmentWorkers.Length; i++)
                _enrichmentWorkers[i] = Task.Run(EnrichmentWorkerLoop);

            _maintenanceTimer = new Timer(_ => SafeMaintenanceTick(), null,
                _maintenanceInterval, _maintenanceInterval);
        }

        public void Dispose()
        {
            NpcapNativeWorkerOwnership.RejectWorkerTransition();
            lock (_captureTransitionGate)
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0) return;

                var failures = new List<Exception>();
                var users = new List<Task>(_enrichmentWorkers) { _uiReaderTask };
                bool retain = true;
                try { retain = !StopCurrentCaptureCore() || _quarantinedNpcap is not null; }
                catch (Exception ex) { _captureCleanupFailed = true; failures.Add(ex); }

                // DisposeAsync observes callbacks without blocking the dispatcher.
                try { if (_maintenanceTimer is { } timer) users.Add(timer.DisposeAsync().AsTask()); }
                catch (Exception ex) { failures.Add(ex); retain = true; }
                _maintenanceTimer = null;
                try { if (_uiDiagnosticsTimer is { } timer) users.Add(timer.DisposeAsync().AsTask()); }
                catch (Exception ex) { failures.Add(ex); retain = true; }

                try { _serviceCts.Cancel(); }
                catch (Exception ex) { failures.Add(ex); retain = true; }
                _uiChannel.Writer.TryComplete();
                _enrichmentChannel.Writer.TryComplete();
                lock (_manualLookupGate)
                {
                    if (_manualLookupDrained is { } manual) users.Add(manual.Task);
                }

                // Never synchronously await dispatcher work or a background continuation
                // under the capture transition gate. The one completion task is stable.
                _ = Task.Run(async () =>
                {
                    try
                    {
                        if (failures.Count != 0) throw new AggregateException("Shutdown initiation failed; shared resources retained.", failures);
                        if (retain) throw new InvalidOperationException("Capture cleanup not confirmed; shared resources retained.");
                        await CompleteManagedCleanupAsync(users, _providerHealth.WaitForPendingAsync,
                            DisposeAbuseClient, _whoisLimiter.Dispose, _reputationLimiter.Dispose,
                            _vpnLimiter.Dispose, _geoIpService.Dispose, _serviceCts.Dispose).ConfigureAwait(false);
                        _cleanupCompletion.TrySetResult();
                    }
                    catch (Exception ex)
                    {
                        _cleanupCompletion.TrySetException(ex);
                        // Dispose-only callers may not observe the task; log and observe it here.
                        _ = _cleanupCompletion.Task.Exception;
                        Log(ex);
                    }
                });
            }
        }

        private void DisposeAbuseClient()
        {
            lock (_abuseClientLock)
            {
                _abuseClient?.Dispose();
                _abuseClient = null;
            }
        }

        // Actual cleanup path. All admitted users must finish before shared-resource disposal.
        // If a user cannot be proven terminal, do not release its resources.
        internal static async Task CompleteManagedCleanupAsync(IEnumerable<Task> users,
            Func<Task> drainProviders, params Action[] disposals)
        {
            await Task.WhenAll(users).ConfigureAwait(false);
            await drainProviders().ConfigureAwait(false);
            var failures = new List<Exception>();
            foreach (var dispose in disposals)
            {
                try { dispose(); }
                catch (Exception ex) { failures.Add(ex); }
            }
            if (failures.Count != 0) throw new AggregateException("Shared resource disposal failed.", failures);
        }

        private CancellationToken GetRunToken()
        {
            lock (_lifecycleLock)
                return _runCts?.Token ?? _serviceCts.Token;
        }

        private static void Log(Exception ex)
            => Console.Error.WriteLine($"[TrafficCaptureService] {ex.GetType().Name}: {ex.Message}");

        private bool StopCurrentCapture()
        {
            NpcapNativeWorkerOwnership.RejectWorkerTransition();
            lock (_captureTransitionGate) return StopCurrentCaptureCore();
        }

        private bool StopCurrentCaptureCore()
        {
            if (_captureCleanupFailed || _quarantinedNpcap is not null) return false;
            bool cleanupOk = true;
            CancellationTokenSource? run;
            ILiveDevice? device;
            NpcapCallbackSession? callbacks;
            PacketArrivalEventHandler? packetHandler;
            ICaptureSource? source;
            Channel<TrafficRecord>? etwChannel;
            ObservedAssetRegistry? finalAssets;

            lock (_lifecycleLock)
            {
                run = _runCts;
                finalAssets = run is null ? null : _observedAssets;
                finalAssets?.Seal();
                _runCts = null;
                _dnsConnections = null;
                _tlsConnections = null;
                _activeLanHost = null;
                device = _device;
                callbacks = _npcapCallbacks;
                packetHandler = _npcapPacketHandler;
                callbacks?.CloseAdmission();
                _npcapCallbacks = null;
                _npcapPacketHandler = null;
                _device = null;
                _pcapInterfaceContext = null;
                _npcapParserDiagnostics = null;
                _npcapFilterGeneration = null;
                source = _captureSource;
                _captureSource = null;
                etwChannel = _etwChannel;
                _etwChannel = null;
            }

            try { run?.Cancel(); } catch (Exception ex) { cleanupOk = false; Log(ex); }

            bool retainRun = false;
            if (device != null)
            {
                // Admission closed under lifecycle lock; wait outside that lock.
                // A headless subscriber may reenter stop, so the drain is bounded.
                // Do not call native stop/close while an admitted callback may
                // still own a packet span or be waiting on the transition gate.
                bool drained = false;
                if (callbacks is not null && packetHandler is not null)
                {
                    try { drained = callbacks.WaitForDrain(NpcapCallbackSession.DrainBudget); }
                    catch (Exception ex) { Log(ex); }
                }
                var nativeRelease = NpcapNativeReleaseOutcome.DrainFailed;
                if (drained && cleanupOk && callbacks is not null && packetHandler is not null)
                {
                    nativeRelease = NpcapNativeReleaseOutcome.IdentityMismatch;
                    if (device is NpcapOwnedLiveDevice owned)
                    {
                        try
                        {
                            nativeRelease = owned.StopAndClose(callbacks.Snapshot().SessionId, packetHandler);
                            if (owned.ReleaseFailure is { } failure) Log(failure);
                        }
                        catch (Exception ex) { nativeRelease = NpcapNativeReleaseOutcome.StopFailed; Log(ex); }
                    }
                }
                if (!NpcapNativeWorkerOwnership.Released(nativeRelease))
                {
                    cleanupOk = false;
                    retainRun = true;
                    _quarantinedNpcap = (device, run);
                    // No retry, close, disposal, or reuse on an unproven release.
                    Console.Error.WriteLine($"[TrafficCaptureService] Native release blocked: {nativeRelease}");
                }
                // Preserve the accepted synthetic-only evidence authority boundary.
                callbacks?.ReportNativeCleanup(cleanupOk);
                lock (_lifecycleLock)
                {
                    _lastNpcapNativeRelease = nativeRelease;
                    _lastNpcapCallbackStop = callbacks?.Snapshot();
                }
            }

            if (source != null)
            {
                try { source.StopAsync().GetAwaiter().GetResult(); } catch (Exception ex) { cleanupOk = false; Log(ex); }
                try { source.Dispose(); } catch (Exception ex) { cleanupOk = false; Log(ex); }
                if (source is EtwCapture { CleanupFailed: true }) cleanupOk = false;
            }

            etwChannel?.Writer.TryComplete();
            if (!retainRun) run?.Dispose();
            // Only a proven owned-device release permits Npcap reservation release.
            // ETW retains its existing independent cleanup policy.
            var reservation = _captureReservation;
            _captureReservation = null;
            if (cleanupOk) reservation?.Dispose();
            else
            {
                _captureCleanupFailed = true;
                reservation?.Quarantine();
                Volatile.Write(ref _lastCaptureError, "Capture cleanup not confirmed; reservation retained until process exit.");
            }
            if (finalAssets is not null) _assetHistory.Save(finalAssets);
            return cleanupOk;
        }

        // ---- capture start/stop ---------------------------------------

        /// <summary>Populates ComboBox with both SharpPcap and ETW choices.</summary>
        public void LoadDevices(ComboBox deviceCombo, Button startButton)
        {
            if (deviceCombo == null || startButton == null) return;

            var devices = new List<(string Label, object Dev, string Tooltip)>();

            // Npcap normally supplies a vendor description and an internal NPF GUID.
            // Match the GUID against Windows network interface IDs for the familiar
            // "Wi-Fi", "Ethernet", or user-renamed adapter alias.
            var windowsAdapters = new List<CaptureAdapterIdentity>();
            try
            {
                foreach (var adapter in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                    windowsAdapters.Add(new CaptureAdapterIdentity(adapter.Id, adapter.Name, adapter.Description));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Windows adapter names unavailable; using Npcap descriptions: {ex.Message}");
            }

            try
            {
                var pcapDevices = CaptureDeviceList.Instance;
                foreach (var d in pcapDevices)
                {
                    string label = CaptureDeviceLabelFormatter.FormatNpcapLabel(d.Name, d.Description, windowsAdapters);
                    string tooltip = $"{label}\nNpcap description: {d.Description}\nCapture device ID: {d.Name}";
                    devices.Add((label, d, tooltip));
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Failed to enumerate Npcap devices: {ex.Message}");
            }

            // Always add ETW option
            devices.Add(("ETW Kernel Capture (no Npcap required)", "ETW",
                "Windows Event Tracing capture; does not use an Npcap adapter."));

            _dispatcher.Invoke(() =>
            {
                deviceCombo.Items.Clear();
                foreach (var it in devices)
                    deviceCombo.Items.Add(new ComboBoxItem
                    {
                        Content = it.Label,
                        Tag = it.Dev,
                        ToolTip = it.Tooltip
                    });

                if (deviceCombo.Items.Count > 0) deviceCombo.SelectedIndex = 0;
                startButton.IsEnabled = deviceCombo.Items.Count > 0;
            });
        }

        public void StartCapture(ComboBox deviceCombo, Button startButton, Button stopButton)
        {
            NpcapNativeWorkerOwnership.RejectWorkerTransition();
            if (Volatile.Read(ref _disposed) != 0)
                throw new ObjectDisposedException(nameof(TrafficCaptureService));

            if (deviceCombo?.SelectedItem is not ComboBoxItem choice)
            {
                MessageBox.Show("Select a capture source first.", "Capture",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            if (choice.Tag is LanCaptureSelection selectedHost)
            {
                var proceed = MessageBox.Show(
                    LanCaptureDiscovery.FormatVisibilityNotice(selectedHost.Address) +
                    "\n\nCarthago will send one ARP presence check when capture starts so a responding " +
                    "neighbor can appear as link-layer evidence.\n\nStart this local-visibility host filter?",
                    "LAN host filter — local visibility only",
                    MessageBoxButton.OKCancel, MessageBoxImage.Information);
                if (proceed != MessageBoxResult.OK)
                    return;
            }

            CancellationTokenSource? startedRun = null;
            bool cleanupHandled = false, stopped = true;
            try
            {
                lock (_captureTransitionGate)
                {
                    try
                    {
                        var run = PrepareCaptureSession();
                        startedRun = run;
                        if (choice.Tag is string mode && mode.Equals("ETW", StringComparison.OrdinalIgnoreCase))
                        {
                            var etwChannel = Channel.CreateBounded<TrafficRecord>(
                                new BoundedChannelOptions(UiQueueCapacity)
                                {
                                    FullMode = BoundedChannelFullMode.Wait,
                                    SingleReader = true,
                                    SingleWriter = false
                                });
                            var source = new EtwCapture(etwChannel);
                            lock (_lifecycleLock)
                            {
                                _etwChannel = etwChannel;
                                _captureSource = source;
                            }

                            _etwReaderTask = Task.Run(() => EtwReaderLoop(etwChannel.Reader, run.Token));
                            _etwCaptureTask = source.StartAsync();
                            CapturePipelineFailureObserver.Observe(_etwCaptureTask, _etwReaderTask,
                                (stage, error) =>
                                {
                                    Log(new InvalidOperationException($"ETW {stage} failed", error));
                                    HandleCaptureTaskFailure(run, error, deviceCombo, startButton, stopButton);
                                });
                        }
                        else if (choice.Tag is LanCaptureSelection host)
                        {
                            // Explicit device selection narrows this capture only.
                            // Fail closed if the host filter cannot be installed.
                            lock (_lifecycleLock) _activeLanHost = host.Address;
                            var owned = StartPcapCapture(host.Device,
                                LanCaptureDiscovery.ComposeFilter(_currentFilter, host.Address), requireFilter: true);
                            TrySendLanPresenceProbe(host, owned);
                        }
                        else if (choice.Tag is ILiveDevice device)
                        {
                            StartPcapCapture(device, _currentFilter);
                        }
                        else
                        {
                            StopCurrentCapture();
                            MessageBox.Show("Invalid capture selection.", "Capture",
                                MessageBoxButton.OK, MessageBoxImage.Error);
                            return;
                        }
                    }
                    catch
                    {
                        stopped = StopCurrentCaptureCore();
                        cleanupHandled = true;
                        throw;
                    }
                }
                _dispatcher.Invoke(() =>
                {
                    startButton.IsEnabled = false;
                    stopButton.IsEnabled = true;
                    deviceCombo.IsEnabled = false;
                });
            }
            catch (Exception ex)
            {
                if (!cleanupHandled)
                {
                    lock (_captureTransitionGate)
                    {
                        bool sameRun;
                        lock (_lifecycleLock) sameRun = startedRun is not null && ReferenceEquals(_runCts, startedRun);
                        stopped = sameRun && StopCurrentCaptureCore();
                    }
                }
                Log(ex);
                if (stopped) Volatile.Write(ref _lastCaptureError, ex.Message);
                else
                {
                    startButton.IsEnabled = false;
                    stopButton.IsEnabled = false;
                    deviceCombo.IsEnabled = false;
                }
                CaptureFailed?.Invoke(ex);
                MessageBox.Show($"Failed to start capture: {ex.Message}", "Capture",
                    MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        // Shared capture-session initialization for desktop and foreground host.
        private CancellationTokenSource PrepareCaptureSession()
        {
            if (Volatile.Read(ref _disposed) != 0)
                throw new ObjectDisposedException(nameof(TrafficCaptureService));
            // Capture sources must not overlap: release the previous session first.
            if (!StopCurrentCaptureCore()) throw new InvalidOperationException("Previous capture cleanup not confirmed; restart the process.");
            _captureReservation = WindowsCaptureReservation.Acquire();
            Volatile.Write(ref _lastCaptureError, null);
            Interlocked.Exchange(ref _capturedAtStart, Interlocked.Read(ref _packetsCaptured));
            Interlocked.Exchange(ref _deliveredAtStart, Interlocked.Read(ref _uiRecordsDelivered));
            Interlocked.Exchange(ref _droppedAtStart, Interlocked.Read(ref _packetsDroppedByQueue));
            Interlocked.Exchange(ref _parsedAtStart, Interlocked.Read(ref _packetsParsedOk));
            Interlocked.Exchange(ref _parseErrorsAtStart, Interlocked.Read(ref _packetsParseErrors));
            Interlocked.Exchange(ref _lastCapturedTicks, 0);
            Interlocked.Exchange(ref _lastUiDeliveredTicks, 0);
            Interlocked.Exchange(ref _captureStartedTicks, DateTime.UtcNow.Ticks);
            var run = CancellationTokenSource.CreateLinkedTokenSource(_serviceCts.Token);
            lock (_lifecycleLock)
            {
                _runCts = run;
                _lastNpcapNativeRelease = null;
                _dnsConnections = new DnsConnectionEnrichment();
                _tlsConnections = new TlsConnectionEnrichment();
                _observedAssets = new ObservedAssetRegistry();
            }
            return run;
        }

        /// <summary>Foreground-only Npcap start, no WPF controls or implicit filter fallback.</summary>
        public void StartHeadlessNpcap(ILiveDevice device, string? filter = null)
        {
            NpcapNativeWorkerOwnership.RejectWorkerTransition();
            if (!_headless) throw new InvalidOperationException("Headless mode required.");
            if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(TrafficCaptureService));
            ArgumentNullException.ThrowIfNull(device);
            lock (_captureTransitionGate)
            {
                try
                {
                    PrepareCaptureSession();
                    StartPcapCapture(device, filter, requireFilter: true);
                }
                catch
                {
                    StopCurrentCaptureCore();
                    throw;
                }
            }
        }

        /// <summary>Stop capture and observe managed cleanup completion. Cancellation cancels only this wait.</summary>
        public async Task StopHeadlessAsync(CancellationToken token)
        {
            if (!_headless) throw new InvalidOperationException("Headless mode required.");
            Dispose();
            await CleanupCompletion.WaitAsync(token).ConfigureAwait(false);
        }

        public void StopCapture(Button startButton, Button stopButton, ComboBox deviceCombo)
        {
            bool stopped = StopCurrentCapture();
            if (Volatile.Read(ref _disposed) != 0) return;
            if (stopped) Volatile.Write(ref _lastCaptureError, null);
            else MessageBox.Show("Capture cleanup not confirmed. Close CARTHAGO before restarting capture.", "Capture", MessageBoxButton.OK, MessageBoxImage.Error);

            _dispatcher.Invoke(() =>
            {
                startButton.IsEnabled = stopped;
                stopButton.IsEnabled = false;
                deviceCombo.IsEnabled = stopped;
            });
        }

        private void HandleCaptureTaskFailure(
            CancellationTokenSource run, Exception error,
            ComboBox deviceCombo, Button startButton, Button stopButton)
        {
            Log(error);
            if (_dispatcher.HasShutdownStarted || _dispatcher.HasShutdownFinished) return;

            _ = _dispatcher.BeginInvoke(new Action(() =>
            {
                // A stopped or replaced capture must not corrupt the new session's UI.
                lock (_lifecycleLock)
                {
                    if (!ReferenceEquals(_runCts, run) || _disposed != 0)
                        return;
                }

                bool stopped = StopCurrentCapture();
                if (stopped) Volatile.Write(ref _lastCaptureError, error.Message);
                startButton.IsEnabled = stopped;
                stopButton.IsEnabled = false;
                deviceCombo.IsEnabled = stopped;
                CaptureFailed?.Invoke(error);
            }), DispatcherPriority.Normal);
        }

        private NpcapOwnedLiveDevice StartPcapCapture(ILiveDevice selected, string? captureFilter = null, bool requireFilter = false)
        {
            ArgumentNullException.ThrowIfNull(selected);
            var interfaceContext = CaptureInterfaceEnrichment.Resolve(selected.Name, selected.Description);
            PacketArrivalEventHandler handler;
            Guid sessionId;
            lock (_lifecycleLock) sessionId = _observedAssets.SessionId;
            var device = NpcapOwnedLiveDevice.Create(selected, sessionId);
            lock (_lifecycleLock)
            {
                var callbacks = new NpcapCallbackSession(sessionId);
                handler = (sender, packet) => OnPacketArrival(callbacks, sender, packet);
                _device = device;
                _pcapInterfaceContext = interfaceContext;
                _npcapParserDiagnostics = new NpcapParserDiagnostics(sessionId);
                _npcapFilterGeneration = null;
                _npcapCallbacks = callbacks;
                _npcapPacketHandler = handler;
            }

            // The shared stop path owns cleanup even on partial startup.
            device.OnPacketArrival += handler;
            device.Open();

            var requested = NpcapFilterGeneration.Normalize(captureFilter);
            bool acknowledged = false;
            if (requested is not null)
            {
                try { device.Filter = requested; acknowledged = true; }
                catch (Exception ex) when (!requireFilter)
                { Console.Error.WriteLine($"Failed to set capture filter '{requested}': {ex.Message}"); }
            }

            // Admit callbacks only after configuration setup has returned. This
            // managed boundary does not authenticate a native producer generation.
            lock (_lifecycleLock)
                _npcapFilterGeneration = new NpcapFilterGeneration(sessionId, requested, acknowledged);
            device.StartOwned();
            return device;
        }

        private static void TrySendLanPresenceProbe(LanCaptureSelection host, ILiveDevice owned)
        {
            if (host.LocalInterface is null || owned.MacAddress is null)
                return;

            try
            {
                owned.SendPacket(NpcapArpDiscovery.BuildRequest(
                    owned.MacAddress,
                    host.LocalInterface.Address,
                    host.Address));
            }
            catch (Exception ex)
            {
                // The capture is still useful for naturally occurring local
                // traffic even if this optional one-shot presence check fails.
                Console.Error.WriteLine($"LAN presence check failed for {host.Address}: {ex.Message}");
            }
        }

        // ---- Capture pipelines ----------------------------------------
        private void OnPacketArrival(NpcapCallbackSession callbacks, object sender, PacketCapture packet)
        {
            CancellationToken token;
            CaptureInterfaceContext? interfaceContext;
            NpcapParserDiagnostics diagnostics;
            lock (_lifecycleLock)
            {
                if (_runCts is null || _runCts.IsCancellationRequested || _disposed != 0 ||
                    _device is null || _npcapParserDiagnostics is null || _npcapFilterGeneration is null)
                    return;
                if (sender is ILiveDevice senderDevice && !ReferenceEquals(senderDevice, _device))
                    return;
                if (!callbacks.TryEnterCurrent(_npcapCallbacks))
                    return; // old subscription, including reuse of the same device object
                token = _runCts.Token;
                interfaceContext = _pcapInterfaceContext;
                // A late completion retains its original diagnostics owner.
                // It cannot increment the replacement session's counters.
                diagnostics = _npcapParserDiagnostics;
            }

            try
            {
                Interlocked.Increment(ref _packetsCaptured);
                Interlocked.Exchange(ref _lastCapturedTicks, DateTime.UtcNow.Ticks);
                // Exactly one coarse outcome for each completed adapter observation.
                // Only exceptions retain the historical lifetime parse-error count.
                var outcome = _packetHandler.ObservePacket(packet);
                diagnostics.RecordObservation(outcome);
                if (outcome.Error is { } error)
                {
                    Interlocked.Increment(ref _packetsParseErrors);
                    Log(error);
                    return;
                }

                var record = outcome.Record;
                if (record is null) return;
                Interlocked.Increment(ref _packetsParsedOk);
                try
                {
                    CaptureInterfaceEnrichment.Apply(record, interfaceContext ?? CaptureInterfaceContext.UnknownNpcap);
                    PublishRecord(record, token);
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref _npcapPostParseErrors);
                    diagnostics.RecordPostParseException();
                    Log(ex);
                }
            }
            finally { callbacks.Release(); }
        }

        private async Task EtwReaderLoop(ChannelReader<TrafficRecord> reader, CancellationToken token)
        {
            try
            {
                await foreach (var record in reader.ReadAllAsync(token).ConfigureAwait(false))
                {
                    Interlocked.Increment(ref _packetsCaptured);
                    Interlocked.Exchange(ref _lastCapturedTicks, DateTime.UtcNow.Ticks);
                    Interlocked.Increment(ref _packetsParsedOk);
                    CaptureInterfaceEnrichment.Apply(record, CaptureInterfaceContext.Etw);
                    PublishRecord(record, token);
                }
            }
            catch (OperationCanceledException) { /* capture stopped */ }
            catch (Exception ex)
            {
                Log(ex);
                throw; // A dead record reader must be surfaced as capture failure.
            }
        }

        internal static bool IsCurrentEnrichmentRun(CancellationToken? current, CancellationToken work)
            => current.HasValue && current.Value == work && !work.IsCancellationRequested;

        // Caller holds the lifecycle lock: registry observations and queue admission
        // must belong to the same run, even if correlation ran before a restart.
        internal static bool TryObservePublishedAssets(CancellationToken? current, CancellationToken work,
            ObservedAssetRegistry registry, TrafficRecord record, DateTimeOffset now)
        {
            if (!IsCurrentEnrichmentRun(current, work)) return false;
            registry.Observe(record, now);
            registry.Communications.Observe(record, now);
            return true;
        }

        // Caller holds the lifecycle lock. A rejected current-session write
        // requests fallback; detached work must not charge the fallback counter.
        internal static bool TryAdmitEnrichment(ChannelWriter<EnrichmentWork> writer,
            CancellationToken? current, EnrichmentWork work, ref long fallbacks)
        {
            if (!IsCurrentEnrichmentRun(current, work.RunToken)) return false;
            if (writer.TryWrite(work)) return false;
            Interlocked.Increment(ref fallbacks);
            return true;
        }

        private void PublishRecord(TrafficRecord record, CancellationToken runToken)
        {
            if (runToken.IsCancellationRequested || _serviceCts.IsCancellationRequested)
                return;

            EndpointIpEnrichment.Apply(record);

            // Correlate in capture publication order, before asynchronous workers
            // or queue fallback. The cache belongs to this capture session only.
            DnsConnectionEnrichment? dns;
            TlsConnectionEnrichment? tls;
            lock (_lifecycleLock)
            {
                if (!IsCurrentEnrichmentRun(_runCts?.Token, runToken)) return;
                dns = _dnsConnections;
                tls = _tlsConnections;
            }
            long observedAt = Environment.TickCount64;
            dns?.Observe(record, observedAt);
            tls?.Observe(record, observedAt);
            var now = DateTimeOffset.UtcNow;
            bool uiDropped;
            bool fallback;
            lock (_lifecycleLock)
            {
                if (!TryObservePublishedAssets(_runCts?.Token, runToken, _observedAssets, record, now)) return;
                _coverageHealth.ObservePublication(record);

                // Nonblocking channel admission shares the lifecycle boundary.
                // Do not enqueue detached work or charge its drops to a new run.
                uiDropped = !_headless && !_uiChannel.Writer.TryWrite(new CaptureSessionRecord<TrafficRecord>(record, runToken));
                if (uiDropped) Interlocked.Increment(ref _packetsDroppedByQueue);
                fallback = TryAdmitEnrichment(_enrichmentChannel.Writer, _runCts?.Token,
                    new EnrichmentWork(record, runToken, Stopwatch.GetTimestamp()), ref _enrichmentFallbacks);
            }

            // Never call the rule engine while holding the lifecycle lock.
            if (uiDropped) RuleEngine.ReportCaptureDrops(1);
            if (fallback && IsEnrichmentRunActive(runToken))
                EvaluateRules(record);
        }

        private bool IsEnrichmentRunActive(CancellationToken token)
        {
            lock (_lifecycleLock)
                return IsCurrentEnrichmentRun(_runCts?.Token, token);
        }

        // Stop detaches the session before signalling its token. Classify the
        // terminal outcome against the same lifecycle boundary as admission.
        internal static void RecordEnrichmentWorkerEnd(EnrichmentWorkerHealth health,
            CancellationToken? current, CancellationToken workToken, bool returned, long elapsedMs)
            => health.End(returned, !IsCurrentEnrichmentRun(current, workToken), elapsedMs);

        internal static async Task DrainEnrichmentItemsAsync<T>(
            ChannelReader<T> reader, Func<T, Task> process,
            Action<Exception> reportFault, CancellationToken serviceToken)
        {
            await foreach (var work in reader.ReadAllAsync(serviceToken).ConfigureAwait(false))
            {
                serviceToken.ThrowIfCancellationRequested();
                try
                {
                    await process(work).ConfigureAwait(false);
                }
                catch (Exception ex) when (!serviceToken.IsCancellationRequested)
                {
                    // A failed record must not permanently remove a worker.
                    // Do not retry: evaluation may already have had side effects.
                    reportFault(ex);
                }
            }
        }

        private async Task EnrichmentWorkerLoop()
        {
            try
            {
                await DrainEnrichmentItemsAsync(_enrichmentChannel.Reader, async work =>
                {
                    if (!IsEnrichmentRunActive(work.RunToken))
                    {
                        _workerHealth.SkipCancelled();
                        return;
                    }
                    long start = Stopwatch.GetTimestamp();
                    _workerHealth.Start((long)Stopwatch.GetElapsedTime(work.EnqueuedAt, start).TotalMilliseconds);
                    bool returned = false;
                    try
                    {
                        await EnrichAsync(work.Record, work.RunToken, work.EnqueuedAt).ConfigureAwait(false);
                        returned = true;
                    }
                    finally
                    {
                        lock (_lifecycleLock)
                        {
                            RecordEnrichmentWorkerEnd(_workerHealth, _runCts?.Token,
                                work.RunToken, returned,
                                (long)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
                        }
                    }
                }, Log, _serviceCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_serviceCts.IsCancellationRequested) { /* service disposed */ }
            catch (Exception ex) { Log(ex); }
        }

        // ---- UI drain --------------------------------------------------
        private async Task UiChannelReaderLoop()
        {
            try
            {
                await CaptureUiDrain.RunAsync(_uiChannel.Reader, UiBatchSize, async batch =>
                {
                    if (batch.Count > 0)
                    {
                        var ageMs = Math.Max(0, (DateTime.UtcNow.Ticks - batch[0].EnqueuedUtcTicks) / TimeSpan.TicksPerMillisecond);
                        Interlocked.Exchange(ref _uiOldestBatchWaitMs, ageMs);
                    }
                    var queuedAt = Stopwatch.GetTimestamp();
                    await _dispatcher.InvokeAsync(() =>
                    {
                        var dispatcherWaitMs = (long)(1000.0 * (Stopwatch.GetTimestamp() - queuedAt) / Stopwatch.Frequency);
                        Interlocked.Exchange(ref _uiDispatcherWaitMs, dispatcherWaitMs);
                        long maxWait;
                        do
                        {
                            maxWait = Interlocked.Read(ref _uiMaxDispatcherWaitMs);
                            if (dispatcherWaitMs <= maxWait) break;
                        } while (Interlocked.CompareExchange(ref _uiMaxDispatcherWaitMs, dispatcherWaitMs, maxWait) != maxWait);
                        var stopwatch = Stopwatch.StartNew();
                        var subscriberMs = 0L;
                        var delivered = new List<TrafficRecord>(batch.Count);
                        foreach (var pending in batch)
                        {
                            try
                            {
                                var didDeliver = pending.TryDeliver(r =>
                                {
                                    var subscriberClock = Stopwatch.StartNew();
                                    TrafficRecordReceived?.Invoke(r);
                                    subscriberClock.Stop();
                                    subscriberMs += subscriberClock.ElapsedMilliseconds;
                                    delivered.Add(r);
                                    Interlocked.Increment(ref _uiRecordsDelivered);
                                    Interlocked.Exchange(ref _lastUiDeliveredTicks, DateTime.UtcNow.Ticks);
                                });
                                if (!didDeliver) Interlocked.Increment(ref _uiSkippedCanceled);
                            }
                            catch (Exception ex) { Log(ex); /* keep other records flowing */ }
                        }
                        // A single bounded collection notification per successful batch.
                        // Exceptions here must never stop the capture or rule pipeline.
                        try { if (delivered.Count != 0) TrafficBatchReceived?.Invoke(delivered); }
                        catch (Exception ex) { Log(ex); }
                        Interlocked.Exchange(ref _uiSubscriberBatchMs, subscriberMs);
                        stopwatch.Stop();
                        var ms = stopwatch.ElapsedMilliseconds;
                        Interlocked.Increment(ref _uiBatchesDelivered);
                        Interlocked.Exchange(ref _uiBatchLastDurationMs, ms);
                        long previous;
                        do
                        {
                            previous = Interlocked.Read(ref _uiBatchMaxDurationMs);
                            if (ms <= previous) break;
                        } while (Interlocked.CompareExchange(ref _uiBatchMaxDurationMs, ms, previous) != previous);
                    }, DispatcherPriority.Background);
                }, _serviceCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_serviceCts.IsCancellationRequested) { /* service disposed */ }
            catch (Exception ex)
            {
                Log(ex);
                throw; // Observer reports the terminal UI-drain failure.
            }
        }

        private void HandleUiDrainFailure(Exception error)
        {
            Log(error);
            if (Volatile.Read(ref _disposed) != 0 || _dispatcher.HasShutdownStarted || _dispatcher.HasShutdownFinished)
                return;

            _ = _dispatcher.BeginInvoke(new Action(() =>
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                StopCurrentCapture();
                Volatile.Write(ref _lastCaptureError, $"UI record delivery stopped: {error.Message}");
                CaptureFailed?.Invoke(error);
            }), DispatcherPriority.Normal);
        }

        private void WriteUiDiagnostics()
        {
            if (string.IsNullOrWhiteSpace(_uiDiagnosticsPath) ||
                Interlocked.Exchange(ref _uiDiagnosticsWriting, 1) != 0) return;
            try
            {
                var path = _uiDiagnosticsPath;
                var folder = Path.GetDirectoryName(path);
                if (!string.IsNullOrWhiteSpace(folder)) Directory.CreateDirectory(folder);
                var header = "timestampUtc,queueDepth,captured,uiDelivered,queueDrops,batches,oldestBatchWaitMs,dispatcherWaitMs,maxDispatcherWaitMs,subscriberBatchMs,skippedCanceled" + Environment.NewLine;
                var row = string.Join(",", new[]
                {
                    DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                    _uiChannel.Reader.Count.ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _packetsCaptured).ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _uiRecordsDelivered).ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _packetsDroppedByQueue).ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _uiBatchesDelivered).ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _uiOldestBatchWaitMs).ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _uiDispatcherWaitMs).ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _uiMaxDispatcherWaitMs).ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _uiSubscriberBatchMs).ToString(CultureInfo.InvariantCulture),
                    Interlocked.Read(ref _uiSkippedCanceled).ToString(CultureInfo.InvariantCulture)
                }) + Environment.NewLine;
                if (!File.Exists(path)) File.AppendAllText(path, header);
                File.AppendAllText(path, row);
            }
            catch (Exception ex) { Log(ex); }
            finally { Interlocked.Exchange(ref _uiDiagnosticsWriting, 0); }
        }

        // ---- enrichment + rules ---------------------------------------
        internal static bool IsProcessObservationFresh(long enqueuedAt, long observedAt)
            => observedAt >= enqueuedAt && Stopwatch.GetElapsedTime(enqueuedAt, observedAt) <= TimeSpan.FromSeconds(2);

        private Task EnrichAsync(TrafficRecord rec, CancellationToken ct, long enqueuedAt)
        {
            void Report(string stage, Exception ex)
                => Console.Error.WriteLine($"Enrichment {stage} error: {ex.Message}");

            Task Stage(string name, Func<Task> action)
                => EnrichmentEvaluationGuard.RunStageAsync(action, ex => Report(name, ex), ct);

            return EnrichmentEvaluationGuard.RunAsync(async () =>
            {
                await Stage("geo", () =>
                {
                    EnrichGeo(rec);
                    return Task.CompletedTask;
                }).ConfigureAwait(false);

                await Stage("process", async () =>
                {
                    if (rec.ProcessId > 0)
                    {
                        rec.ProcessAttribution ??= "CaptureProvided";
                        return; // Do not replace capture-provided process identity.
                    }
                    if ((!rec.IsTcp && !rec.IsUdp)
                        || (rec.SourcePort is not > 0 && rec.DestinationPort is not > 0))
                    {
                        rec.ProcessAttribution = "NotApplicable";
                        return;
                    }
                    if (rec.SrcIsLocalHost != true && rec.DstIsLocalHost != true)
                    {
                        rec.ProcessAttribution = rec.SrcIsLocalHost == false && rec.DstIsLocalHost == false
                            ? "NotLocal" : "LocalHostUnknown";
                        return;
                    }

                    if (!IsProcessObservationFresh(enqueuedAt, Stopwatch.GetTimestamp()))
                    {
                        rec.ProcessAttribution = "ObservationTooOld";
                        rec.ProcessName = "Unknown";
                        return;
                    }

                    var process = await Task.Run(() => WindowsProcessResolver.ResolveProcess(
                        rec.Source ?? string.Empty, rec.SourcePort,
                        rec.Destination ?? string.Empty, rec.DestinationPort,
                        rec.Protocol ?? string.Empty,
                        rec.SrcIsLocalHost == true, rec.DstIsLocalHost == true), ct).ConfigureAwait(false);

                    ct.ThrowIfCancellationRequested();
                    if (!IsProcessObservationFresh(enqueuedAt, Stopwatch.GetTimestamp()))
                    {
                        rec.ProcessAttribution = "ObservationTooOld";
                        rec.ProcessName = "Unknown";
                        return;
                    }

                    if (process is { ProcessId: > 0 })
                    {
                        rec.ProcessId = process.ProcessId;
                        rec.ProcessName = process.ProcessName;
                        rec.ProcessAttribution = rec.IsTcp ? "TcpSocketTable" : "UdpLocalBinding";
                    }
                    else
                    {
                        rec.ProcessAttribution = "Unresolved";
                        rec.ProcessName ??= "Unknown";
                    }
                }).ConfigureAwait(false);

                // Count only while the originating run is still current.
                // Serialize the check and counter update with stop/start.
                lock (_lifecycleLock)
                {
                    if (!IsCurrentEnrichmentRun(_runCts?.Token, ct)) return;
                    _coverageHealth.ObserveProcess(rec);
                    // Keep process coverage and communication metadata on the same
                    // side of the stop/seal boundary. No provider I/O under this lock.
                    _observedAssets.Communications.AddMetadata(rec);
                }

                // Local process hints remain available even if remote classification times out.
                rec.LocalVpnProcessHint = rec.ProcessId > 0 && ProcessNameSignal.IsVpnProcess(rec.ProcessName);
                var prefs = PreferencesService.Current;
                var target = GetWhoisTarget(rec);
                if (target is null)
                {
                    rec.WhoisEnrichmentStatus = "NotApplicable";
                    rec.ReputationEnrichmentStatus = "NotApplicable";
                    rec.VpnEnrichmentStatus = "NotApplicable";
                    return;
                }

                if (_headless)
                {
                    // Foreground host is local-only by default. No remote IP lookups.
                    rec.WhoisEnrichmentStatus = "Disabled";
                    rec.ReputationEnrichmentStatus = "Disabled";
                    rec.VpnEnrichmentStatus = "Disabled";
                    return;
                }

                rec.WhoisEnrichmentStatus = prefs.EnableWhois ? "Pending" : "Disabled";
                rec.ReputationEnrichmentStatus = prefs.EnableReputation ? "Pending" : "Disabled";

                if (prefs.EnableWhois)
                {
                    await Stage("whois", async () =>
                    {
                        var lookup = await _providerHealth.LookupAsync("whois",
                            token => EnrichWithWhoisAsync(target, token), RemoteLookupBudget, ct).ConfigureAwait(false);
                        rec.WhoisEnrichmentStatus = lookup.Status.ToString();
                        var w = lookup.Value;
                        if (w is null) return;
                        rec.WhoisLookupIp = target;
                        rec.WhoisASN = w.Asn ?? rec.WhoisASN;
                        rec.WhoisOrganization = w.Org ?? rec.WhoisOrganization;
                        rec.WhoisCountry = w.CountryCode ?? rec.WhoisCountry;
                        rec.WhoisRegistrar = w.Registrar ?? rec.WhoisRegistrar;
                        rec.WhoisAbuseContact = w.Abuse ?? rec.WhoisAbuseContact;
                        Interlocked.Increment(ref _whoisEnriched);
                    }).ConfigureAwait(false);
                }

                if (prefs.EnableReputation)
                {
                    await Stage("reputation", async () =>
                    {
                        var lookup = await _providerHealth.LookupAsync("reputation",
                            token => EnrichWithReputationAsync(target, token), RemoteLookupBudget, ct).ConfigureAwait(false);
                        rec.ReputationEnrichmentStatus = lookup.Status.ToString();
                        var rep = lookup.Value;
                        if (rep is null) return;
                        rec.ReputationLookupIp = target;
                        rec.ReputationScore = rep.AbuseConfidenceScore;
                        rec.ReputationReports = rep.TotalReports;
                        if (DateTimeOffset.TryParse(rep.LastReportedAt, out var dto))
                            rec.ReputationLastSeen = dto.UtcDateTime;
                        rec.ReputationIsMalicious = IsMalicious(rec.ReputationScore);
                        Interlocked.Increment(ref _reputationEnriched);
                    }).ConfigureAwait(false);
                }

                await Stage("vpn-proxy", async () =>
                {
                    var context = new VpnContext
                    {
                        Ip = target,
                        AllowRdap = prefs.EnableWhois,
                        DstPort = string.Equals(target, rec.Source, StringComparison.Ordinal)
                            ? rec.SourcePort : rec.DestinationPort,
                        Protocol = rec.Protocol,
                        Ja4h = rec.HttpJa4h,
                        Ja4x = rec.TlsJa4x,
                        Sni = rec.Sni,
                        ProcessName = rec.ProcessName,
                        AbuseScore = rec.ReputationScore
                    };
                    var lookup = await _providerHealth.LookupAsync("vpn-proxy",
                        token => ClassifyVpnAsync(context, token), RemoteLookupBudget, ct).ConfigureAwait(false);
                    rec.VpnEnrichmentStatus = lookup.Status.ToString();
                    var classification = lookup.Value;
                    if (classification is null) return;

                    rec.IsVpn = classification.IsVpn;
                    rec.IsProxy = classification.IsProxy;
                    rec.NetworkType = classification.NetworkType;
                    rec.VpnClassificationIp = target;
                    rec.VpnClassificationConfidence = classification.Confidence;
                    rec.VpnPortHint = classification.VpnPortHint;
                }).ConfigureAwait(false);

            }, () => { if (IsEnrichmentRunActive(ct)) EvaluateRules(rec); }, ex => Report("pipeline", ex), ct);
        }

        private async Task<VpnProxyResult?> ClassifyVpnAsync(VpnContext context, CancellationToken ct)
        {
            await _vpnLimiter.WaitAsync(ct).ConfigureAwait(false);
            try { return await VpnProxyResolver.CheckAsync(context, ct).ConfigureAwait(false); }
            finally { _vpnLimiter.Release(); }
        }

        private void EnrichGeo(TrafficRecord rec)
        {
            lock (_geoIpLock)
            {
                if (!string.IsNullOrWhiteSpace(rec.Source)
                    && IsEnrichablePublicIp(rec.Source))
                {
                    var sourceGeo = _geoIpService.Lookup(rec.Source);
                    if (sourceGeo is not null)
                        TrafficRecordGeoEnrichment.ApplySource(rec, sourceGeo);
                }

                if (!string.IsNullOrWhiteSpace(rec.Destination)
                    && IsEnrichablePublicIp(rec.Destination))
                {
                    var destinationGeo = _geoIpService.Lookup(rec.Destination);
                    if (destinationGeo is not null)
                        TrafficRecordGeoEnrichment.ApplyDestination(rec, destinationGeo);
                }
            }
        }

        private void EvaluateRules(TrafficRecord rec)
        {
            try
            {
                var detections = RuleEngine.Evaluate(rec, PreferencesService.Sensitivity);
                if (detections is not { Count: > 0 }) return;

                Interlocked.Add(ref _ruleEventsRaised, detections.Count);
                foreach (var evt in detections)
                {
                    if (evt is null) continue;
                    try { OtelMetrics.CountRuleHit(evt.GetType().Name); } catch { /* optional metrics */ }
                    RaiseDetection(evt);
                }
            }
            catch (Exception ex) { Log(ex); }
        }

        public async Task ManualReputationLookup(TrafficRecord rec)
        {
            if (rec is null || Volatile.Read(ref _disposed) != 0) return;
            var ip = GetWhoisTarget(rec) ?? rec.Source ?? rec.Destination;
            if (string.IsNullOrWhiteSpace(ip) || !IsEnrichablePublicIp(ip)) return;

            // Admission is synchronized with disposal without taking the capture transition gate.
            lock (_manualLookupGate)
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                if (_manualLookupUsers++ == 0)
                    _manualLookupDrained = new(TaskCreationOptions.RunContinuationsAsynchronously);
            }
            try
            {
                var ct = GetRunToken();
                var lookup = await _providerHealth.LookupAsync("reputation",
                    token => EnrichWithReputationAsync(ip, token), RemoteLookupBudget, ct).ConfigureAwait(false);
                if (ct.IsCancellationRequested) return;
                rec.ReputationEnrichmentStatus = lookup.Status.ToString();
                var rep = lookup.Value;
                if (rep is null) return;

                rec.ReputationLookupIp = ip;
                rec.ReputationScore = rep.AbuseConfidenceScore;
                rec.ReputationReports = rep.TotalReports;
                if (DateTimeOffset.TryParse(rep.LastReportedAt, out var dto))
                    rec.ReputationLastSeen = dto.UtcDateTime;
                rec.ReputationIsMalicious = IsMalicious(rec.ReputationScore);

                EvaluateRules(rec);
            }
            finally
            {
                lock (_manualLookupGate)
                {
                    if (--_manualLookupUsers == 0)
                    {
                        _manualLookupDrained!.TrySetResult();
                        _manualLookupDrained = null;
                    }
                }
            }
        }

        private void RaiseDetection(DetectionEvent evt)
        {
            if (evt is null) return;
            try
            {
                if (_headless || _dispatcher.CheckAccess())
                    DetectionEventRaised?.Invoke(evt);
                else
                    _dispatcher.BeginInvoke(() => DetectionEventRaised?.Invoke(evt));
            }
            catch { /* never let UI explode */ }
        }

        private static bool IsMalicious(int? score)
        {
            if (!score.HasValue) return false;
            var threshold = PreferencesService.Sensitivity switch
            {
                Sensitivity.Relaxed => 90,
                Sensitivity.Aggressive => 50,
                _ => 75
            };
            return score.Value >= threshold;
        }

        // ---- WHOIS and Reputation enrichment helpers ------------------
        private async Task<WhoisInfo?> EnrichWithWhoisAsync(string ip, CancellationToken ct)
        {
            if (_whoisCache.TryGetValue(ip, out var cached) && !cached.IsExpired)
            {
                _providerHealth.RecordCacheHit("whois");
                return cached.Value;
            }

            var lazy = _whoisInflight.GetOrAdd(ip, _ =>
                new Lazy<Task<WhoisInfo?>>(async () =>
                {
                    await _whoisLimiter.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        var raw = await WhoisResolver.LookupRawAsync(ip, ct).ConfigureAwait(false);
                        ct.ThrowIfCancellationRequested();
                        if (string.IsNullOrWhiteSpace(raw)) return null;
                        if (raw.StartsWith("WHOIS lookup failed:", StringComparison.OrdinalIgnoreCase))
                            throw new InvalidOperationException("RDAP lookup failed");

                        var info = new WhoisInfo
                        {
                            Asn = WhoisResolver.GetASN(raw),
                            Org = WhoisResolver.GetOrganization(raw) ?? WhoisResolver.GetRegistrar(raw),
                            CountryCode = WhoisResolver.GetCountry(raw),
                            Registrar = WhoisResolver.GetRegistrar(raw),
                            Abuse = WhoisResolver.GetAbuseContact(raw)
                        };
                        if (string.IsNullOrWhiteSpace(info.Asn) && string.IsNullOrWhiteSpace(info.Org)
                            && string.IsNullOrWhiteSpace(info.CountryCode) && string.IsNullOrWhiteSpace(info.Registrar)
                            && string.IsNullOrWhiteSpace(info.Abuse)) return null;
                        _whoisCache[ip] = CacheEntry<WhoisInfo>.From(info, WhoisTtl);
                        return info;
                    }
                    finally
                    {
                        _whoisLimiter.Release();
                    }
                }, LazyThreadSafetyMode.ExecutionAndPublication));

            try { return await lazy.Value.ConfigureAwait(false); }
            finally { _whoisInflight.TryRemove(ip, out _); }
        }

        private async Task<ReputationInfo?> EnrichWithReputationAsync(string ip, CancellationToken ct)
        {
            if (_reputationCache.TryGetValue(ip, out var cached) && !cached.IsExpired)
            {
                _providerHealth.RecordCacheHit("reputation");
                return cached.Value;
            }

            var lazy = _reputationInflight.GetOrAdd(ip, _ =>
                new Lazy<Task<ReputationInfo?>>(async () =>
                {
                    await _reputationLimiter.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        var client = GetOrCreateAbuseClient();
                        if (client is null) return null;

                        // Named args to avoid overload ambiguity in some SDKs
                        var resp = await client.CheckAsync(ip: ip, maxAgeInDays: 90, ct: ct).ConfigureAwait(false);
                        ct.ThrowIfCancellationRequested();
                        if (resp is null) return null;

                        var rep = new ReputationInfo
                        {
                            AbuseConfidenceScore = resp.AbuseConfidenceScore,
                            TotalReports = resp.TotalReports,
                            LastReportedAt = resp.LastReportedAt
                        };
                        _reputationCache[ip] = CacheEntry<ReputationInfo>.From(rep, ReputationTtl);
                        return rep;
                    }
                    finally
                    {
                        _reputationLimiter.Release();
                    }
                }, LazyThreadSafetyMode.ExecutionAndPublication));

#pragma warning disable CS8603 // possible null return — caller handles null
            try { return await lazy.Value.ConfigureAwait(false); }
            finally { _reputationInflight.TryRemove(ip, out _); }
#pragma warning restore CS8603
        }

        private AbuseIpdbClient? GetOrCreateAbuseClient()
        {
            var key = AbuseIpDbApiKey;
            if (string.IsNullOrWhiteSpace(key)) return null;
            lock (_abuseClientLock)
            {
                _abuseClient ??= new AbuseIpdbClient(key!);
                return _abuseClient;
            }
        }

        // ---- helpers ---------------------------------------------------
        public void ApplyFilter(string? bpf)
        {
            NpcapNativeWorkerOwnership.RejectWorkerTransition();
            string? message;
            try
            {
                message = StageFilterChange(bpf) switch
                {
                    NpcapFilterChangeDisposition.RestartRequired =>
                        "Filter staged for the next capture. The current capture and its filter are unchanged. Stop capture explicitly before starting with the new filter; live filter changes are unavailable.",
                    NpcapFilterChangeDisposition.UnsupportedEtw =>
                        "BPF capture filters are available only with Npcap, not ETW.",
                    NpcapFilterChangeDisposition.CleanupBlocked =>
                        "Filter staged, but capture cleanup is not confirmed. Restart the process before capturing again.",
                    _ => null
                };
            }
            catch (Exception ex)
            {
                Log(ex);
                message = $"Failed to stage capture filter: {ex.Message}";
            }
            // Do not display a modal dialog while holding a transition lock.
            if (message is null) return;
            if (_headless) throw new InvalidOperationException(message);
            MessageBox.Show(message, "Capture filter", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        // Deliberately never calls a native API. Stop/start remains an explicit
        // operator action through the existing callback drain and reservation path.
        internal NpcapFilterChangeDisposition StageFilterChange(string? bpf)
        {
            NpcapNativeWorkerOwnership.RejectWorkerTransition();
            lock (_captureTransitionGate)
            {
                _currentFilter = NpcapFilterGeneration.Normalize(bpf);
                if (_captureCleanupFailed || _quarantinedNpcap is not null)
                    return NpcapFilterChangeDisposition.CleanupBlocked;
                lock (_lifecycleLock)
                {
                    if (_device is null && _npcapCallbacks is null)
                        return _captureSource is null ? NpcapFilterChangeDisposition.StagedForNextStart
                            : NpcapFilterChangeDisposition.UnsupportedEtw;
                    var requested = LanCaptureDiscovery.ComposeFilter(_currentFilter, _activeLanHost);
                    var callbacks = _npcapCallbacks?.Snapshot();
                    return callbacks is { AdmissionClosed: false } gate &&
                        _npcapFilterGeneration is { } generation && generation.SessionId == gate.SessionId &&
                        generation.IsAcknowledgedMatch(requested)
                        ? NpcapFilterChangeDisposition.AlreadyAcknowledged
                        : NpcapFilterChangeDisposition.RestartRequired;
                }
            }
        }

        public void SetDefaultFilter(string? bpf)
        {
            NpcapNativeWorkerOwnership.RejectWorkerTransition();
            lock (_captureTransitionGate)
                _currentFilter = NpcapFilterGeneration.Normalize(bpf);
        }

        private static bool IsEnrichablePublicIp(string ip)
            => EndpointIpEnrichment.Classify(ip) == "Public";

        private static string? GetWhoisTarget(TrafficRecord record)
        {
            bool srcPublic = IsEnrichablePublicIp(record.Source ?? string.Empty);
            bool dstPublic = IsEnrichablePublicIp(record.Destination ?? string.Empty);
            if (srcPublic && dstPublic)
                return record.DstIsLocalHost == true && record.SrcIsLocalHost != true
                    ? record.Source : record.Destination;
            if (srcPublic) return record.Source;
            if (dstPublic) return record.Destination;
            return null;
        }

        private void SafeMaintenanceTick()
        {
            try
            {
                // prune expired cache entries
                PruneCache(_whoisCache);
                PruneCache(_reputationCache);

                ObservedAssetRegistry? assets;
                lock (_lifecycleLock) assets = _runCts is null ? null : _observedAssets;
                if (assets is not null) _assetHistory.Save(assets);

                // Foreground host polls counters; no dispatcher work without a message pump.
                if (_headless) return;
                // publish stats snapshot (non-blocking)
                var snap = GetStats();
                try
                {
                    if (_dispatcher.CheckAccess()) StatsUpdated?.Invoke(snap);
                    else _dispatcher.BeginInvoke(DispatcherPriority.Background,
                        new Action(() => { if (Volatile.Read(ref _disposed) == 0) StatsUpdated?.Invoke(snap); }));
                }
                catch (Exception ex) { Log(ex); }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Maintenance tick error: {ex.Message}");
            }
        }

        private static void PruneCache<T>(ConcurrentDictionary<string, CacheEntry<T>> dict)
        {
            foreach (var kvp in dict)
            {
                if (kvp.Value.IsExpired)
                    dict.TryRemove(kvp.Key, out _);
            }
        }

        internal static (EnrichmentStorageSnapshot Storage, (int Retained, int Closed, long CapacityRejections)? Tls)
            SnapshotSessionHealth(ObservedAssetRegistry registry, TlsConnectionEnrichment? tls, CheckpointHealthSnapshot checkpoints)
            => (new(registry.Communications.CapacitySnapshot(), registry.CapacitySnapshot(), checkpoints),
                tls?.GetDetailedCapacityHealth());

        public StatsSnapshot GetStats()
        {
            // Capture both session-owned sources under one lifecycle boundary.
            // Checkpoint counters are service-lifetime, not session counters.
            var checkpoints = _assetHistory.HealthSnapshot();
            (EnrichmentStorageSnapshot Storage, (int Retained, int Closed, long CapacityRejections)? Tls) session;
            Guid registrySessionId;
            bool registryRunPresent;
            NpcapParserSessionSnapshot? parserSession;
            lock (_lifecycleLock)
            {
                registrySessionId = _observedAssets.SessionId;
                registryRunPresent = _runCts is { IsCancellationRequested: false };
                session = SnapshotSessionHealth(_observedAssets, _tlsConnections, checkpoints);
                parserSession = _npcapParserDiagnostics?.Snapshot();
            }
            return new()
            {
            PacketsCaptured = Interlocked.Read(ref _packetsCaptured),
            PacketsParsedOk = Interlocked.Read(ref _packetsParsedOk),
            PacketsParseErrors = Interlocked.Read(ref _packetsParseErrors),
            NpcapPostParseErrors = Interlocked.Read(ref _npcapPostParseErrors),
            NpcapParserSession = parserSession,
            PacketsDroppedByQueue = Interlocked.Read(ref _packetsDroppedByQueue),
            UiBatchesDelivered = Interlocked.Read(ref _uiBatchesDelivered),
            UiBatchLastDurationMs = Interlocked.Read(ref _uiBatchLastDurationMs),
            UiBatchMaxDurationMs = Interlocked.Read(ref _uiBatchMaxDurationMs),
            RuleEventsRaised = Interlocked.Read(ref _ruleEventsRaised),
            WhoisEnriched = Interlocked.Read(ref _whoisEnriched),
            ReputationEnriched = Interlocked.Read(ref _reputationEnriched),
            EnrichmentFallbacks = Interlocked.Read(ref _enrichmentFallbacks),
            WhoisCacheSize = _whoisCache.Count,
            ReputationCacheSize = _reputationCache.Count,
            EnrichmentQueueDepth = _enrichmentChannel.Reader.CanCount ? _enrichmentChannel.Reader.Count : null,
            EnrichmentProviders = _providerHealth.Snapshot(),
            EnrichmentWorkers = _workerHealth.Snapshot(),
            EnrichmentCoverage = _coverageHealth.Snapshot(),
            EnrichmentStorage = session.Storage,
            RegistrySessionId = registrySessionId,
            RegistryRunPresent = registryRunPresent,
            TlsCapacity = session.Tls,
            GeoCityDatabaseStatus = _geoIpService.CityDatabaseStatus,
            GeoAsnDatabaseStatus = _geoIpService.AsnDatabaseStatus,
            GeoCityLookupHealth = _geoIpService.CityLookupHealth,
            GeoAsnLookupHealth = _geoIpService.AsnLookupHealth,
            GeoCacheHealth = _geoIpService.CacheHealth,
            ProcessMetadataCache = WindowsProcessResolver.GetMetadataCacheHealth(),
            ProcessMetadataCacheCapacity = WindowsProcessResolver.GetMetadataCacheCapacityHealth(),
            NativeProcessLookups = new[] {
                WindowsProcessResolver.GetNativeLookupHealth("TCP", System.Net.Sockets.AddressFamily.InterNetwork),
                WindowsProcessResolver.GetNativeLookupHealth("TCP", System.Net.Sockets.AddressFamily.InterNetworkV6),
                WindowsProcessResolver.GetNativeLookupHealth("UDP", System.Net.Sockets.AddressFamily.InterNetwork),
                WindowsProcessResolver.GetNativeLookupHealth("UDP", System.Net.Sockets.AddressFamily.InterNetworkV6)
            }
            };
        }

        public CaptureFlowSnapshot GetCaptureFlowSnapshot()
        {
            bool running;
            lock (_lifecycleLock) running = _runCts is { IsCancellationRequested: false };

            var started = Interlocked.Read(ref _captureStartedTicks);
            var lastCaptured = Interlocked.Read(ref _lastCapturedTicks);
            var lastDisplayed = Interlocked.Read(ref _lastUiDeliveredTicks);
            var captured = Math.Max(0, Interlocked.Read(ref _packetsCaptured) - Interlocked.Read(ref _capturedAtStart));
            var displayed = Math.Max(0, Interlocked.Read(ref _uiRecordsDelivered) - Interlocked.Read(ref _deliveredAtStart));
            var dropped = Math.Max(0, Interlocked.Read(ref _packetsDroppedByQueue) - Interlocked.Read(ref _droppedAtStart));
            var assessment = CaptureFlowHealth.Assess(running && started != 0,
                ToUtcOffset(started) ?? DateTimeOffset.UtcNow, captured, displayed, dropped,
                ToUtcOffset(lastCaptured), ToUtcOffset(lastDisplayed), DateTimeOffset.UtcNow);
            return new CaptureFlowSnapshot(assessment.State, captured, displayed, dropped, assessment.Reason);
        }

        public PerformanceCounterSnapshot GetPerformanceCounterSnapshot()
        {
            var flow = GetCaptureFlowSnapshot();
            return PerformanceCounterSnapshot.Capture(flow.Captured, flow.Displayed, flow.Dropped);
        }

        private static DateTimeOffset? ToUtcOffset(long ticks)
            => ticks > 0 ? new DateTimeOffset(new DateTime(ticks, DateTimeKind.Utc)) : null;

        public sealed record CaptureFlowSnapshot(CaptureFlowState State, long Captured, long Displayed, long Dropped, string Reason);

        public PipelineTelemetry GetHeadlessPipelineTelemetry()
        {
            if (!_headless) throw new InvalidOperationException("Headless telemetry required.");
            bool nativeStarted;
            lock (_lifecycleLock)
                nativeStarted = _device is not null && _device.Started && _runCts is { IsCancellationRequested: false };
            var workers = _workerHealth.Snapshot();
            var totals = RuleEngineHealthState.ReadLifetimeCounters();
            var metrics = RuleEngineMetrics.Snapshot();
            long Sum(string name) => metrics.Where(kv => kv.Key == name || kv.Key.EndsWith(":" + name, StringComparison.Ordinal)).Sum(kv => kv.Value);
            return new(nativeStarted, ToUtcOffset(Interlocked.Read(ref _lastCapturedTicks)),
                _enrichmentChannel.Reader.CanCount ? _enrichmentChannel.Reader.Count : null, EnrichmentQueueCapacity,
                _enrichmentWorkers.Count(t => !t.IsCompleted), _enrichmentWorkers.Length, workers.Faulted,
                Interlocked.Read(ref _enrichmentFallbacks), totals.Evaluations, totals.JournalFailures,
                Sum(RuleMetricNames.RulePersistedTotal), Sum(RuleMetricNames.RuleFailedTotal));
        }

        public CaptureSourceHealth GetCaptureSourceHealth()
        {
            lock (_lifecycleLock)
            {
                if (_captureSource is EtwCapture etw)
                    return new CaptureSourceHealth("ETW", etw.IsRunning,
                        etw.EventsObserved, etw.EventsPublished, etw.EventsDropped, etw.LastError);

                if (_device != null)
                    return new CaptureSourceHealth("Npcap", _runCts is { IsCancellationRequested: false },
                        Math.Max(0, Interlocked.Read(ref _packetsCaptured) - Interlocked.Read(ref _capturedAtStart)),
                        Math.Max(0, Interlocked.Read(ref _packetsParsedOk) - Interlocked.Read(ref _parsedAtStart)),
                        Math.Max(0, Interlocked.Read(ref _packetsParseErrors) - Interlocked.Read(ref _parseErrorsAtStart)),
                        null);
            }

            return new CaptureSourceHealth("Capture source", false, 0, 0, 0, LastCaptureError);
        }

        public void ResetStats()
        {
            Interlocked.Exchange(ref _packetsCaptured, 0);
            Interlocked.Exchange(ref _packetsParsedOk, 0);
            Interlocked.Exchange(ref _packetsParseErrors, 0);
            Interlocked.Exchange(ref _npcapPostParseErrors, 0);
            Interlocked.Exchange(ref _packetsDroppedByQueue, 0);
            Interlocked.Exchange(ref _ruleEventsRaised, 0);
            Interlocked.Exchange(ref _whoisEnriched, 0);
            Interlocked.Exchange(ref _reputationEnriched, 0);
            Interlocked.Exchange(ref _enrichmentFallbacks, 0);
            // Keep the per-session flow diagnostics aligned with the reset counters.
            Interlocked.Exchange(ref _uiRecordsDelivered, 0);
            Interlocked.Exchange(ref _capturedAtStart, 0);
            Interlocked.Exchange(ref _deliveredAtStart, 0);
            Interlocked.Exchange(ref _droppedAtStart, 0);
            Interlocked.Exchange(ref _parsedAtStart, 0);
            Interlocked.Exchange(ref _parseErrorsAtStart, 0);
        }

        // ===== simple cache envelope =====
        private sealed record CacheEntry<T>(T Value, DateTimeOffset ExpiresAt)
        {
            public bool IsExpired => DateTimeOffset.UtcNow >= ExpiresAt;
            public static CacheEntry<T> From(T value, TimeSpan ttl) => new(value, DateTimeOffset.UtcNow.Add(ttl));
        }

        private sealed class ReputationInfo
        {
            public int AbuseConfidenceScore { get; set; }
            public int TotalReports { get; set; }
            public string? LastReportedAt { get; set; }
        }

        private sealed class WhoisInfo
        {
            public string? Asn { get; set; }
            public string? Org { get; set; }
            public string? CountryCode { get; set; }
            public string? Registrar { get; set; }
            public string? Abuse { get; set; }
        }

        // ======= Stats DTO =======
        public sealed class StatsSnapshot
        {
            public long PacketsCaptured { get; init; }
            public long PacketsParsedOk { get; init; }
            // Legacy aggregate: escaped Npcap acquisition and processor exceptions.
            public long PacketsParseErrors { get; init; }
            // Exceptions after a successful Npcap parse, including publication/enrichment.
            public long NpcapPostParseErrors { get; init; }
            // Active Npcap session diagnostics, independent of ResetStats.
            // Null for idle/stopped/ETW; not evidence of native packet delivery.
            public NpcapParserSessionSnapshot? NpcapParserSession { get; init; }
            public long PacketsDroppedByQueue { get; init; }
            public long UiBatchesDelivered { get; init; }
            public long UiBatchLastDurationMs { get; init; }
            public long UiBatchMaxDurationMs { get; init; }
            public long RuleEventsRaised { get; init; }
            public long WhoisEnriched { get; init; }
            public long ReputationEnriched { get; init; }
            public long EnrichmentFallbacks { get; init; }
            public EnrichmentWorkerSnapshot? EnrichmentWorkers { get; init; }
            public EnrichmentCoverageSnapshot? EnrichmentCoverage { get; init; }
            public EnrichmentStorageSnapshot? EnrichmentStorage { get; init; }
            public Guid? RegistrySessionId { get; init; }
            // Lifecycle token presence, not proof of native capture delivery.
            public bool? RegistryRunPresent { get; init; }
            public GeoIpService.DatabaseAvailability? GeoCityDatabaseStatus { get; init; }
            public GeoIpService.DatabaseAvailability? GeoAsnDatabaseStatus { get; init; }
            public GeoIpService.LookupHealthSnapshot? GeoCityLookupHealth { get; init; }
            public GeoIpService.LookupHealthSnapshot? GeoAsnLookupHealth { get; init; }
            public GeoIpService.CacheHealthSnapshot? GeoCacheHealth { get; init; }
            internal WindowsProcessResolver.MetadataCacheMetrics.Snapshot? ProcessMetadataCache { get; init; }
            internal (int Retained, int Closed, long CapacityRejections)? TlsCapacity { get; init; }
            internal (int Count, long Evictions)? ProcessMetadataCacheCapacity { get; init; }
            internal WindowsProcessResolver.ProcessLookupMetrics.Snapshot[]? NativeProcessLookups { get; init; }
            public int WhoisCacheSize { get; init; }
            public int ReputationCacheSize { get; init; }
            public int? EnrichmentQueueDepth { get; init; }
            // Lifetime counters for this capture service, independent of packet-stat resets.
            public IReadOnlyDictionary<string, EnrichmentProviderSnapshot> EnrichmentProviders { get; init; }
                = new Dictionary<string, EnrichmentProviderSnapshot>();
        }
    }
}

// File: Views/MainWindow.Core.cs
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Carthago.Models;
using Carthago.Services;

namespace Carthago
{
    public partial class MainWindow : Window
    {
        // ===== Data collections =====
        private readonly BoundedTrafficRows<TrafficRecord> _traffic = new();
        private readonly ObservableCollection<DetectionEvent> _alerts = new();
        private readonly TrafficGridRefreshCoordinator _trafficGridRefresh = new();
        private readonly System.Windows.Threading.DispatcherTimer _trafficGridRefreshTimer =
            new(System.Windows.Threading.DispatcherPriority.Background)
            {
                Interval = TrafficGridRefreshCoordinator.RefreshInterval
            };

        // ===== Services (assigned in MainWindow.xaml.cs ctor) =====
        private readonly TrafficCaptureService _captureService;
        private readonly BlacklistService _blacklistService;

        // ===== Timers / Counters =====
        private readonly System.Windows.Threading.DispatcherTimer _ppsTimer =
            new() { Interval = TimeSpan.FromSeconds(1) };
        private const int ChartRefreshIntervalSeconds = 3;
        private int _secondsUntilChartRefresh = ChartRefreshIntervalSeconds;
        private bool _protocolChartDirty;
        private bool _talkerChartDirty;
        private bool _severityChartDirty;
        private bool _startupAutoCaptureQueued;
        private bool _syncingSettingsUi;
        private DesktopShutdownGate? _desktopShutdownGate;
        private DesktopShutdownGate ShutdownGate => _desktopShutdownGate ??= new DesktopShutdownGate(Dispatcher);
        private bool _desktopCleanupInitiated;
        private bool _desktopExitPromptActive;
        private static readonly TimeSpan DesktopCleanupObservationBudget = TimeSpan.FromSeconds(30);

        private int _ppsBucket = 0;
        private long _bytesBucket = 0;
        private const int TrafficWindowSeconds = 120;

        // rolling data for "Traffic over time"
        private readonly List<double> _trafficXs = new();
        private readonly List<double> _trafficYs = new();
        // Derived once per sample for the 10-sample moving average.
        // Keeping this rolling series avoids rebuilding averaging arrays during every redraw.
        private readonly List<double> _trafficAverageXs = new();
        private readonly List<double> _trafficAverageYs = new();

        // protocol / talkers / severity
        private readonly Dictionary<string, int> _protocolCounts = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> _talkerCounts = new();
        private readonly Dictionary<string, int> _severityCounts = new()
        {
            ["Info"] = 0,
            ["Low"] = 0,
            ["Medium"] = 0,
            ["High"] = 0,
            ["Critical"] = 0
        };

        // KPI state
        private readonly List<double> _ppsSeries = new();
        private readonly List<double> _mbpsSeries = new();
        private const int KpiWindowPoints = 120;

        private readonly Dictionary<string, DateTime> _hostLastSeen = new();
        private readonly Dictionary<string, DateTime> _connLastSeen = new(); // key: "src>dst:port"
        private readonly TimeSpan ActiveWindow = TimeSpan.FromMinutes(2);

        // === This replaces the old constructor body ===
        partial void AfterInitialize()
        {
            // Reflect persisted preferences in the operator UI/runtime
            try
            {
                PreferencesService.PreferencesChanged += MainWindowPreferencesChanged;
                ApplyRuntimePreferences(PreferencesService.Current, applyActiveCaptureFilter: false);
            }
            catch
            {
                // ignore
            }

            // Hook capture service events
            _captureService.TrafficBatchReceived += CaptureService_TrafficBatchReceived;
            _trafficGridRefreshTimer.Tick += TrafficGridRefreshTimerTick;
            _captureService.DetectionEventRaised += CaptureService_DetectionEventRaised;
            _captureService.CaptureFailed += _ =>
            {
                if (ShutdownGate.Started) return;
                StartButton.IsEnabled = true;
                StopButton.IsEnabled = false;
                DeviceComboBox.IsEnabled = true;
                UpdateMonitoringHeader();
            };

            // Bind grids
            TrafficGrid.ItemsSource = _traffic;
            AlertsGrid.ItemsSource = _alerts;

             // Populate UI & plots
             LoadDevices();       // wrapper defined below
             InitAllPlots();
             UpdateApiKeyStatus();
             InitializeDashboardExperience();
             InitializeDemoMode();
             QueueAutoStartCaptureIfConfigured();

             // PPS / throughput ticker
             _ppsTimer.Tick += (_, __) => UiOperationProfiler.Measure("TrafficTick", () =>
            {
                double x = DateTime.Now.ToOADate();
                _trafficXs.Add(x);
                _trafficYs.Add(_ppsBucket);
                AppendTrafficAverage(x);

                _ppsSeries.Add(_ppsBucket);
                double mbps = (_bytesBucket * 8.0) / 1_000_000.0;
                _mbpsSeries.Add(mbps);

                _ppsBucket = 0;
                _bytesBucket = 0;

                TrimSeries(_ppsSeries, KpiWindowPoints);
                TrimSeries(_mbpsSeries, KpiWindowPoints);

                while (_trafficXs.Count > TrafficWindowSeconds)
                {
                    _trafficXs.RemoveAt(0);
                    _trafficYs.RemoveAt(0);
                }
                TrimTrafficAverageToWindow();

                DateTime cutoff = DateTime.UtcNow - ActiveWindow;
                foreach (var key in _hostLastSeen.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToList())
                    _hostLastSeen.Remove(key);
                foreach (var key in _connLastSeen.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToList())
                    _connLastSeen.Remove(key);

                // Keep packet-rate samples and KPI counters live at 1 Hz.
                // Redraw only the chart surface the analyst can currently see.
                // Analytics-only charts stay dirty while hidden and refresh immediately when opened.
                _secondsUntilChartRefresh--;
                if (_secondsUntilChartRefresh <= 0)
                {
                    if (DashboardView.IsVisible || AnalyticsView.IsVisible)
                        UiOperationProfiler.Measure("TrafficChart", RenderTraffic);

                    if (AnalyticsView.IsVisible)
                    {
                        if (_trafficMapSvc is { } mapService)
                            AnalyticsMapSamplingText.Text =
                                $"Map overlay: {mapService.SkippedOverlayDraws:N0} visual updates skipped because its UI queue was full; capture/detection data is unaffected.";
                        if (_protocolChartDirty)
                        {
                            UiOperationProfiler.Measure("ProtocolChart", RenderProtocol);
                            _protocolChartDirty = false;
                        }
                        if (_talkerChartDirty)
                        {
                            UiOperationProfiler.Measure("TalkerChart", RenderTopTalkers);
                            _talkerChartDirty = false;
                        }
                        if (_severityChartDirty)
                        {
                            UiOperationProfiler.Measure("SeverityChart", RenderSeverity);
                            _severityChartDirty = false;
                        }
                    }

                    _secondsUntilChartRefresh = ChartRefreshIntervalSeconds;
                }

                string chartCountdown = $"Charts refresh in {_secondsUntilChartRefresh}s";
                DashboardChartRefreshCountdownText.Text = chartCountdown;
                AnalyticsChartRefreshCountdownText.Text = chartCountdown;
                UiOperationProfiler.Measure("KpiUpdate", UpdateKpis);
            });
            _ppsTimer.Start();
        }

        private void MainWindowPreferencesChanged(AppPreferences prefs)
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                if (!ShutdownGate.Started)
                    ApplyRuntimePreferences(prefs, applyActiveCaptureFilter: false);
            }));
        }

        private void ApplyRuntimePreferences(AppPreferences prefs, bool applyActiveCaptureFilter)
        {
            ApplyPrefsToSettingsUi(prefs);
            _captureService.SetDefaultFilter(prefs.DefaultCaptureFilter);

            if (applyActiveCaptureFilter && StopButton?.IsEnabled == true && IsNpcapSelection())
                _captureService.ApplyFilter(prefs.DefaultCaptureFilter);
        }

        private void ApplyPrefsToSettingsUi(AppPreferences? prefs = null)
        {
            _syncingSettingsUi = true;
            try
            {
                prefs ??= PreferencesService.Current;

                // 0=Relaxed,1=Balanced,2=Aggressive
                var idx = prefs.Sensitivity switch
                {
                    Sensitivity.Relaxed => 0,
                    Sensitivity.Aggressive => 2,
                    _ => 1
                };
                if (SensitivityCombo != null)
                    SensitivityCombo.SelectedIndex = idx;
                if (AutoStartCheck != null)
                    AutoStartCheck.IsChecked = prefs.AutoStartCapture;
                if (EnableWhoisCheck != null)
                    EnableWhoisCheck.IsChecked = prefs.EnableWhois;
                if (EnableRepCheck != null)
                    EnableRepCheck.IsChecked = prefs.EnableReputation;
                if (DefaultFilterText != null)
                    DefaultFilterText.Text = prefs.DefaultCaptureFilter ?? string.Empty;

                var dashboard = prefs.Dashboard ?? new DashboardPreferences();
                if (DashboardMinimalModeCheck != null)
                    DashboardMinimalModeCheck.IsChecked = dashboard.UseMinimalDashboard;
                if (DashboardEmptyByDefaultCheck != null)
                    DashboardEmptyByDefaultCheck.IsChecked = dashboard.ShowEmptyDashboardByDefault;
                if (DashboardShowIncidentsCheck != null)
                    DashboardShowIncidentsCheck.IsChecked = dashboard.ShowIncidentsSection;
                if (DashboardShowAnomaliesCheck != null)
                    DashboardShowAnomaliesCheck.IsChecked = dashboard.ShowAnomaliesSection;
                if (DashboardShowStatisticsCheck != null)
                    DashboardShowStatisticsCheck.IsChecked = dashboard.ShowStatisticsSection;
                if (DashboardShowTimelineCheck != null)
                    DashboardShowTimelineCheck.IsChecked = dashboard.ShowTimelineSection;
                if (DashboardShowBaselineCheck != null)
                    DashboardShowBaselineCheck.IsChecked = dashboard.ShowBaselineSection;
                if (DashboardShowMlCheck != null)
                    DashboardShowMlCheck.IsChecked = dashboard.ShowMlSection;
                if (DashboardShowRecommendedActionsCheck != null)
                    DashboardShowRecommendedActionsCheck.IsChecked = dashboard.ShowRecommendedActionsSection;
                if (DashboardShowRawSummaryCheck != null)
                    DashboardShowRawSummaryCheck.IsChecked = dashboard.ShowRawSummarySection;
                if (DashboardShowCiscoCheck != null)
                    DashboardShowCiscoCheck.IsChecked = dashboard.ShowCiscoSection;
                if (DashboardShowSinkCheck != null)
                    DashboardShowSinkCheck.IsChecked = dashboard.ShowSinkSection;
                if (DashboardShowForensicsCheck != null)
                    DashboardShowForensicsCheck.IsChecked = dashboard.ShowForensicsShortcutsSection;
                if (DashboardShowDemoCheck != null)
                {
                    DashboardShowDemoCheck.IsEnabled = _demoModeEnabled;
                    DashboardShowDemoCheck.IsChecked = _demoModeEnabled && dashboard.ShowDemoSection;
                }
            }
            finally
            {
                _syncingSettingsUi = false;
            }
        }

        private void QueueAutoStartCaptureIfConfigured()
        {
            if (_startupAutoCaptureQueued || !PreferencesService.Current.AutoStartCapture)
                return;

            _startupAutoCaptureQueued = true;
            Dispatcher.BeginInvoke(new Action(() =>
            {
                try
                {
                    if (!ShutdownGate.Started && DeviceComboBox?.Items.Count > 0 && StartButton?.IsEnabled == true)
                    {
                        _captureService.StartCapture(DeviceComboBox, StartButton, StopButton);
                        StartButton.IsEnabled = true;
                        UpdateCaptureToggleButtonState();
                        UpdateMonitoringHeader();
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Auto-start capture failed: {ex.Message}");
                }
            }), System.Windows.Threading.DispatcherPriority.Background);
        }

        private bool IsNpcapSelection()
        {
            var selectedSource = (DeviceComboBox?.SelectedItem as ComboBoxItem)?.Content?.ToString();
            return !string.IsNullOrWhiteSpace(selectedSource)
                   && selectedSource.StartsWith("Npcap:", StringComparison.OrdinalIgnoreCase);
        }

        private static void TrimSeries(List<double> series, int max)
        {
            while (series.Count > max) series.RemoveAt(0);
        }

        private static string FormatThroughput(double mbps)
        {
            if (mbps >= 1000) return $"{mbps / 1000.0:0.##} Gbps";
            if (mbps >= 1) return $"{mbps:0.##} Mbps";
            if (mbps >= 0.001) return $"{mbps * 1000.0:0.#} kbps";
            return $"{mbps * 1_000_000.0:0} bps";
        }

        private static DateTime ParseIso(string? s) =>
            DateTime.TryParse(s, out var dt) ? DateTime.SpecifyKind(dt, DateTimeKind.Utc) : DateTime.UtcNow;

        private (string name, long bytes) GetTopProcess2Min()
        {
            DateTime cutoff = DateTime.UtcNow - ActiveWindow;

            var byProc = _traffic.GetRetainedSnapshot()
                .Where(r => ParseIso(r.Timestamp) >= cutoff && !string.IsNullOrWhiteSpace(r.ProcessName))
                .GroupBy(r => r.ProcessName ?? "Unknown")
                .Select(g => new { Name = g.Key, Bytes = (long)g.Sum(x => Math.Max(0, x.Length)) })
                .OrderByDescending(x => x.Bytes)
                .FirstOrDefault();

            return byProc == null ? ("N/A", 0) : (byProc.Name ?? "Unknown", byProc.Bytes);
        }

        private void UpdateKpis()
        {
            double ppsNow = _ppsSeries.LastOrDefault();
            PpsValueText.Text = $"{ppsNow:0}";

            double mbpsNow = _mbpsSeries.LastOrDefault();
            ThroughputValueText.Text = FormatThroughput(mbpsNow);

            ActiveHostsText.Text = _hostLastSeen.Count.ToString();
            ActiveConnsText.Text = _connLastSeen.Count.ToString();

            var (pname, pbytes) = GetTopProcess2Min();
            TopProcessText.Text = pname.Equals("N/A", StringComparison.OrdinalIgnoreCase)
                ? "N/A"
                : $"{pname} ({(pbytes / 1_000_000.0):0.##} MB)";

            DateTime cutoff60 = DateTime.UtcNow.AddSeconds(-60);
            var recent = _alerts.Where(a => a.Timestamp >= cutoff60).ToList();
            int cnt = recent.Count;
            int hi = recent.Count(a => a.Severity.ToString().Equals("High", StringComparison.OrdinalIgnoreCase));
            int crit = recent.Count(a => a.Severity.ToString().Equals("Critical", StringComparison.OrdinalIgnoreCase));
            Alerts60sText.Text = cnt == 0 ? "0" : $"{cnt}  (C:{crit}  H:{hi})";

            // These legacy spark controls live in a collapsed compatibility container.
            // Do not spend UI-thread work rebuilding them while they are not visible.
            if (PpsSpark.IsVisible)
                RenderSpark(PpsSpark, _ppsSeries);
            if (ThroughputSpark.IsVisible)
                RenderSpark(ThroughputSpark, _mbpsSeries);
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            base.OnClosing(e);
            if (e.Cancel || ShutdownGate.CanClose) return;

            // The first normal close must not trigger OnMainWindowClose shutdown.
            // Queue initiation after the current Closing event has returned.
            e.Cancel = true;
            if (ShutdownGate.TryBegin())
                Dispatcher.BeginInvoke(new Action(CompleteDesktopClose));
            else if (ShutdownGate.Unconfirmed && !_desktopExitPromptActive)
                Dispatcher.BeginInvoke(new Action(PromptUnconfirmedExit));
        }

        private async void CompleteDesktopClose()
        {
            if (ShutdownGate.Closed) return;
            try
            {
                var error = await ShutdownGate.ObserveAsync(() =>
                {
                    if (Content is UIElement content) content.IsEnabled = false;
                    Title = "Carthago — completing shutdown";
                    return BeginDesktopCleanup();
                }, DesktopCleanupObservationBudget);
                if (ShutdownGate.Closed) return;
                if (error is null && ShutdownGate.CanClose)
                {
                    Close();
                    return;
                }
                Console.Error.WriteLine("[DesktopShutdown] Cleanup not confirmed: " + error?.GetType().Name);
                Title = "Carthago — shutdown not confirmed";
                PromptUnconfirmedExit();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[DesktopShutdown] Close orchestration failed: " + ex.GetType().Name);
            }
        }

        private void PromptUnconfirmedExit()
        {
            if (!ShutdownGate.Unconfirmed || _desktopExitPromptActive) return;
            _desktopExitPromptActive = true;
            try
            {
                var choice = MessageBox.Show(this,
                    "Capture-service cleanup was not confirmed. Exit without confirmed cleanup? " +
                    "Choosing No leaves this window open; closing it again asks the same question. " +
                    "Cleanup is not retried.", "Carthago shutdown", MessageBoxButton.YesNo,
                    MessageBoxImage.Warning, MessageBoxResult.No);
                if (choice == MessageBoxResult.Yes && ShutdownGate.AuthorizeUnconfirmedExit())
                {
                    Console.Error.WriteLine("[DesktopShutdown] Operator chose exit without confirmed cleanup.");
                    Close();
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[DesktopShutdown] Exit confirmation failed: " + ex.GetType().Name);
            }
            finally { _desktopExitPromptActive = false; }
        }

        private Task BeginDesktopCleanup()
        {
            if (_desktopCleanupInitiated) throw new InvalidOperationException("Desktop cleanup already initiated.");
            _desktopCleanupInitiated = true;
            var failures = new List<Exception>();
            void Attempt(Action action)
            {
                try { action(); }
                catch (Exception ex) { failures.Add(ex); }
            }
            Attempt(CancelLanCaptureDiscovery);
            Attempt(() => _trafficGridRefreshTimer.Stop());
            _trafficGridRefreshTimer.Tick -= TrafficGridRefreshTimerTick;
            Attempt(() => _trafficGridRefresh.Stop());
            PreferencesService.PreferencesChanged -= MainWindowPreferencesChanged;
            _captureService.TrafficBatchReceived -= CaptureService_TrafficBatchReceived;
            _captureService.DetectionEventRaised -= CaptureService_DetectionEventRaised;
            // Unsubscribe UI callbacks while analytics is still alive. The Closed event
            // disposes SinkHost, so cleanup must run before base.OnClosed.
            Attempt(CleanupDashboardExperience);
            Attempt(() => _ppsTimer?.Stop());
            Attempt(() => _dashboardHeaderTimer?.Stop());
            Attempt(_captureService.Dispose);
            if (failures.Count != 0)
                return Task.FromException(new AggregateException("Desktop cleanup initiation failed.", failures));
            return _captureService.CleanupCompletion;
        }

        protected override void OnClosed(EventArgs e)
        {
            var confirmed = ShutdownGate.Confirmed && _captureService.CleanupCompletion.IsCompletedSuccessfully;
            ShutdownGate.MarkClosed();
            // OS/application-forced close may bypass or ignore cancellation. Preserve
            // existing best-effort initiation, never label it a confirmed close.
            try
            {
                if (!_desktopCleanupInitiated)
                {
                    var completion = BeginDesktopCleanup();
                    _ = completion.ContinueWith(t =>
                    {
                        _ = t.Exception;
                        Console.Error.WriteLine("[DesktopShutdown] Forced-close cleanup faulted.");
                    }, default, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                }
                if (!confirmed)
                    Console.Error.WriteLine("[DesktopShutdown] Window closed without confirmed managed cleanup.");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[DesktopShutdown] Forced-close initiation failed: " + ex.GetType().Name);
            }
            finally { base.OnClosed(e); }
        }

        // ===== Added to replace deleted handlers from MainWindow.Commands.cs =====

        // Wrapper used by AfterInitialize()
        private void LoadDevices()
        {
            try
            {
                _captureService.LoadDevices(DeviceComboBox, StartButton);
                UpdateCaptureToggleButtonState();
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Failed to enumerate capture devices:\n{ex.Message}", "Carthago",
                    MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        // Start/Stop button handlers referenced in XAML
        private void StartButton_Click(object sender, RoutedEventArgs e)
        {
            if (StopButton.IsEnabled)
                _captureService.StopCapture(StartButton, StopButton, DeviceComboBox);
            else
                _captureService.StartCapture(DeviceComboBox, StartButton, StopButton);

            StartButton.IsEnabled = StopButton.IsEnabled || DeviceComboBox.Items.Count > 0;
            UpdateCaptureToggleButtonState();
            UpdateMonitoringHeader();
        }

        private void StopButton_Click(object sender, RoutedEventArgs e)
        {
            _captureService.StopCapture(StartButton, StopButton, DeviceComboBox);
            StartButton.IsEnabled = DeviceComboBox.Items.Count > 0;
            UpdateCaptureToggleButtonState();
            UpdateMonitoringHeader();
        }

    }
}

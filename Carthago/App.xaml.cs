// File: App.xaml.cs
using System;
using System.Threading;
using System.Threading.Tasks;
using System.Linq;
using Carthago.Contracts;
using Carthago.Services.Cli;
using System.Windows;
using Carthago.Services;
using DotNetEnv;

namespace Carthago
{
    public partial class App : Application
    {
        private CancellationTokenSource? _threatCts;
        private CancellationTokenSource? _cliCts;
        private JournalCapacityMonitorHost? _journalCapacityMonitorHost;

        public App()
        {
            this.DispatcherUnhandledException += (s, e) =>
            {
                MessageBox.Show(e.Exception.ToString(), "Unhandled exception",
                    MessageBoxButton.OK, MessageBoxImage.Error);
                e.Handled = true;
            };
        }

        protected override async void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            // Explicit opt-in. Never start a listener during ordinary WPF startup.
            if (e.Args.Contains("--enable-cli-ipc", StringComparer.Ordinal))
            {
                _cliCts = new CancellationTokenSource();
                var token = _cliCts.Token;
                _ = Task.Run(async () =>
                {
                    try { await WindowsLocalReadPipe.ServeInvestigationAsync(CliInvestigationHost.QueryAsync, token); }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        Console.Error.WriteLine("[CLI] Local v3 investigation endpoint unavailable.");
                    }
                });
                _ = Task.Run(async () =>
                {
                    try { await WindowsLocalReadPipe.ServeLiveAsync(CliLiveQueryHost.QueryAsync, token); }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        Console.Error.WriteLine("[CLI] Local v2 query endpoint unavailable.");
                    }
                });
                _ = Task.Run(async () =>
                {
                    try { await WindowsLocalReadPipe.ServeAsync(CliReadHost.Query, token); }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        Console.Error.WriteLine("[CLI] Local read endpoint unavailable.");
                    }
                });
            }

            // Reputation enrichment is optional. Do not block the monitoring UI
            // with a modal dialog when running offline or without a local .env file.
            try
            {
                var localEnv = System.IO.Path.Combine(AppContext.BaseDirectory, ".env");
                if (System.IO.File.Exists(localEnv))
                    Env.Load(localEnv);
                else if (System.IO.File.Exists(".env"))
                    Env.Load();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Do not log the exception message: configuration parsing may expose secrets.
                Console.Error.WriteLine("[Configuration] Optional .env could not be loaded: " + ex.GetType().Name);
            }

            if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ABUSEIPDB_API_KEY")))
                Console.Error.WriteLine("[Configuration] ABUSEIPDB_API_KEY not configured; reputation lookups disabled.");

            // Start the R531 producer only when the operator has explicitly supplied
            // thresholds, an interval and a non-maintenance policy in the environment.
            try
            {
                _journalCapacityMonitorHost = JournalCapacityMonitorHost.TryStartFromEnvironment();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Console.Error.WriteLine("[R531] Journal capacity monitor was not started: " + ex.GetType().Name);
            }

            // Warm the bundled IANA service registry locally before packet capture.
            // This never performs network I/O; remote IANA updates are explicit only.
            try
            {
                await PortServiceResolver.InitializeAsync();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[PortServiceResolver] local init failed: {ex.Message}");
            }

            // Initialize threat feed (downloads to Data/ThreatIntel and refreshes in background)
            try
            {
                _threatCts = new CancellationTokenSource();
                await ThreatFeedService.InitializeAsync(_threatCts.Token);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[ThreatFeed] init failed: {ex.Message}");
            }
        }

        protected override void OnExit(ExitEventArgs e)
        {
            _journalCapacityMonitorHost?.Stop();
            _cliCts?.Cancel();
            _threatCts?.Cancel();
            base.OnExit(e);
        }
    }
}

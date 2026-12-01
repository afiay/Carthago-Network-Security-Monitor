using System;
using System.Linq;
using Carthago.Models;
using Carthago.Services;

namespace Carthago.Tests;

public sealed class ObservedAssetRegistryTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 13, 0, 0, 0, TimeSpan.Zero);
    private const string Adapter = "12345678-1234-1234-1234-123456789abc";
    private static TrafficRecord Arp(string source = "192.168.1.10", string mac = "02:11:22:33:44:55",
        string adapter = Adapter) => new()
    {
        Protocol = "ARP", Source = source, Destination = "192.168.1.99",
        MacSource = mac, MacDestination = "FF:FF:FF:FF:FF:FF",
        CaptureInterfaceId = adapter, CaptureInterfaceEvidence = "WindowsInterfaceGuid",
        ArpSenderMacMatchesFrame = true
    };
    private static TrafficRecord Local() => new()
    {
        IsTcp = true, TcpFlags = 0x12, Source = "192.168.1.10", Destination = "8.8.8.8",
        SourcePort = 443, DestinationPort = 50000, SrcIsLocalHost = true,
        MacDestination = "02:11:22:33:44:55", CaptureBackend = "ETW"
    };

    [Fact]
    public void Same_Scoped_Mac_Retains_Multiple_Claims_And_Times()
    {
        var registry = new ObservedAssetRegistry();
        registry.Observe(Arp(), Now);
        registry.Observe(Arp("192.168.1.20", "02-11-22-33-44-55"), Now.AddSeconds(2));
        var asset = Assert.Single(registry.Snapshot());
        Assert.Equal("192.168.1.10; 192.168.1.20", asset.Addresses);
        Assert.Equal(2L, asset.Observations);
        Assert.NotEqual(asset.FirstSeenUtc, asset.LastSeenUtc);
        Assert.DoesNotContain("192.168.1.99", asset.Addresses);
    }

    [Fact]
    public void Conflicting_Macs_And_Interfaces_Are_Not_Merged()
    {
        var registry = new ObservedAssetRegistry();
        registry.Observe(Arp(), Now);
        registry.Observe(Arp(mac: "02:11:22:33:44:66"), Now);
        registry.Observe(Arp(adapter: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"), Now);
        Assert.Equal(3, registry.Snapshot().Count);
    }

    [Fact]
    public void Invalid_Unscoped_Or_Inconsistent_Arp_Claims_Are_Rejected()
    {
        var registry = new ObservedAssetRegistry();
        registry.Observe(Arp(mac: "FF:FF:FF:FF:FF:FF"), Now);
        registry.Observe(Arp(source: "0.0.0.0"), Now);
        var unscoped = Arp(); unscoped.CaptureInterfaceEvidence = "Unresolved";
        registry.Observe(unscoped, Now);
        var mismatch = Arp(); mismatch.ArpSenderMacMatchesFrame = false;
        registry.Observe(mismatch, Now);
        Assert.Empty(registry.Snapshot());
    }

    [Fact]
    public void Local_Host_Uses_Only_Own_Ip_And_SynAck_Service()
    {
        var registry = new ObservedAssetRegistry();
        registry.Observe(Local(), Now);
        var row = Assert.Single(registry.Snapshot());
        Assert.Equal("Local host IP", row.Evidence);
        Assert.Equal("192.168.1.10", row.Addresses);
        Assert.Null(row.Mac);
        Assert.Equal("443", row.Services);
        var syn = Local(); syn.TcpFlags = 2; syn.SourcePort = 12345;
        registry.Observe(syn, Now);
        Assert.Equal("443", Assert.Single(registry.Snapshot()).Services);
    }

    [Fact]
    public void Routed_Remote_Ips_And_Ordinary_Private_Peers_Do_Not_Become_Mac_Assets()
    {
        var registry = new ObservedAssetRegistry();
        var record = Local(); record.SrcIsLocalHost = false;
        registry.Observe(record, Now);
        record.Source = "192.168.1.20";
        registry.Observe(record, Now);
        Assert.Empty(registry.Snapshot());
    }

    [Fact]
    public void Session_And_Capacity_Are_Bounded()
    {
        var registry = new ObservedAssetRegistry();
        for (int i = 0; i < 2100; i++)
            registry.Observe(Arp(mac: $"02:11:22:33:{i >> 8:X2}:{i & 255:X2}"), Now);
        Assert.Equal(2048, registry.Snapshot().Count);
        Assert.Empty(new ObservedAssetRegistry().Snapshot());
    }

    [Fact]
    public void Reassigned_Address_Remains_Conflicting_Passive_Claims_Not_Verified_Identity()
    {
        var registry = new ObservedAssetRegistry();
        registry.Observe(Arp(), Now);
        registry.Observe(Arp(mac: "02:11:22:33:44:66"), Now.AddHours(1));
        var rows = registry.Snapshot();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, row =>
        {
            Assert.Equal("ARP sender claim", row.Evidence);
            Assert.Equal("192.168.1.10", row.Addresses);
            Assert.Equal(Adapter, row.InterfaceScope);
        });
        Assert.NotEqual(rows[0].Mac, rows[1].Mac);
        Assert.NotEqual(rows[0].LastSeenUtc, rows[1].LastSeenUtc);
        Assert.Equal("02:11:22:33:44:66", rows[0].Mac);
    }

    [Fact]
    public void Sealed_Registry_Retains_Capacity_Evidence_And_Replacement_Starts_Empty()
    {
        var previous = new ObservedAssetRegistry(Now);
        for (int i = 0; i < 2049; i++)
            previous.Observe(Arp(mac: $"02:11:22:33:{i >> 8:X2}:{i & 255:X2}"), Now);
        for (int i = 0; i < 2049; i++)
        {
            var outbound = Local();
            outbound.TcpFlags = 2;
            outbound.DstIsLocalHost = false;
            outbound.CaptureInterfaceId = Adapter;
            outbound.CaptureInterfaceEvidence = "WindowsInterfaceGuid";
            outbound.Destination = $"8.8.{i >> 8}.{i & 255}";
            previous.Communications.Observe(outbound, Now);
        }
        var finalCommunications = previous.Communications.CapacitySnapshot();
        Assert.Equal(new RegistryCapacitySnapshot(2048, 2048, 1), finalCommunications);
        var finalCapacity = previous.CapacitySnapshot();
        Assert.Equal(new RegistryCapacitySnapshot(2048, 2048, 1), finalCapacity);
        Assert.Equal(2048, previous.Snapshot().Count);
        previous.Seal();
        var late = Local();
        late.TcpFlags = 2;
        late.DstIsLocalHost = false;
        late.CaptureInterfaceId = Adapter;
        late.CaptureInterfaceEvidence = "WindowsInterfaceGuid";
        late.Destination = "8.8.9.1";
        previous.Communications.Observe(late, Now.AddSeconds(1));
        Assert.Equal(finalCommunications, previous.Communications.CapacitySnapshot());
        previous.Observe(Arp(mac: "02:11:22:33:FF:FF"), Now.AddSeconds(1));
        Assert.Equal(finalCapacity, previous.CapacitySnapshot());

        var replacement = new ObservedAssetRegistry(Now.AddSeconds(2));
        Assert.NotEqual(previous.SessionId, replacement.SessionId);
        Assert.Empty(replacement.Snapshot());
        Assert.Empty(replacement.Communications.Snapshot());
        Assert.Equal(new RegistryCapacitySnapshot(0, 2048, 0), replacement.Communications.CapacitySnapshot());
        Assert.Equal(finalCommunications, previous.Communications.CapacitySnapshot());
        Assert.Equal(new RegistryCapacitySnapshot(0, 2048, 0), replacement.CapacitySnapshot());
        Assert.Equal(finalCapacity, previous.CapacitySnapshot());

        // Exercise the production health projection, not a synthetic StatsSnapshot.
        // Checkpoints are service-lifetime evidence and survive registry replacement.
        var checkpoints = new CheckpointHealthSnapshot(3, 1, "test diagnostic");
        var stoppedHealth = TrafficCaptureService.SnapshotSessionHealth(previous, null, checkpoints);
        Assert.Equal(new(finalCommunications, finalCapacity, checkpoints), stoppedHealth.Storage);
        Assert.Null(stoppedHealth.Tls);

        var activeHealth = TrafficCaptureService.SnapshotSessionHealth(
            replacement, new TlsConnectionEnrichment(), checkpoints);
        Assert.Equal(new(replacement.Communications.CapacitySnapshot(),
            replacement.CapacitySnapshot(), checkpoints), activeHealth.Storage);
        Assert.Equal((0, 0, 0L), activeHealth.Tls);

        // A replacement session may accumulate new observations without resurrecting
        // or modifying the sealed predecessor's capacity and health evidence.
        replacement.Observe(Arp(mac: "02:11:22:33:AA:01"), Now.AddSeconds(3));
        var replacementOutbound = Local();
        replacementOutbound.TcpFlags = 2;
        replacementOutbound.DstIsLocalHost = false;
        replacementOutbound.CaptureInterfaceId = Adapter;
        replacementOutbound.CaptureInterfaceEvidence = "WindowsInterfaceGuid";
        replacementOutbound.Destination = "8.8.9.2";
        replacement.Communications.Observe(replacementOutbound, Now.AddSeconds(3));
        var replacementHealth = TrafficCaptureService.SnapshotSessionHealth(replacement, null, checkpoints);
        Assert.Equal(new RegistryCapacitySnapshot(1, 2048, 0), replacementHealth.Storage.Assets);
        Assert.Equal(new RegistryCapacitySnapshot(1, 2048, 0), replacementHealth.Storage.Destinations);
        Assert.Equal(checkpoints, replacementHealth.Storage.Checkpoints);
        Assert.Equal(new EnrichmentStorageSnapshot(finalCommunications, finalCapacity, checkpoints),
            TrafficCaptureService.SnapshotSessionHealth(previous, null, checkpoints).Storage);
    }
    [Fact]
    public async System.Threading.Tasks.Task Concurrent_Sealing_And_Health_Projection_Preserve_Final_Capacity()
    {
        // Exercise production registry synchronization and the service's health projection
        // without requiring a native capture device or assuming worker scheduling order.
        var registry = new ObservedAssetRegistry(Now);
        var checkpoints = new CheckpointHealthSnapshot(2, 1, "retained");
        var start = new System.Threading.ManualResetEventSlim(false);
        var readers = System.Linq.Enumerable.Range(0, 4).Select(_ =>
            System.Threading.Tasks.Task.Run(() =>
            {
                start.Wait();
                var lastAssetCount = 0;
                var lastDestinationCount = 0;
                long lastAssetRejected = 0;
                long lastDestinationRejected = 0;
                for (int i = 0; i < 250; i++)
                {
                    var snapshot = TrafficCaptureService.SnapshotSessionHealth(registry, null, checkpoints);
                    var assets = snapshot.Storage.Assets;
                    var destinations = snapshot.Storage.Destinations;
                    Assert.Equal(2048, assets.Limit);
                    Assert.Equal(2048, destinations.Limit);
                    Assert.InRange(assets.Count, lastAssetCount, 2048);
                    Assert.InRange(destinations.Count, lastDestinationCount, 2048);
                    Assert.True(assets.Rejected >= lastAssetRejected);
                    Assert.True(destinations.Rejected >= lastDestinationRejected);
                    Assert.Equal(checkpoints, snapshot.Storage.Checkpoints);
                    Assert.Null(snapshot.Tls);
                    lastAssetCount = assets.Count;
                    lastDestinationCount = destinations.Count;
                    lastAssetRejected = assets.Rejected;
                    lastDestinationRejected = destinations.Rejected;
                }
            })).ToArray();
        var writer = System.Threading.Tasks.Task.Run(() =>
        {
            start.Wait();
            for (int i = 0; i < 2100; i++)
            {
                registry.Observe(Arp(mac: $"02:11:22:33:{i >> 8:X2}:{i & 255:X2}"), Now);
                var outbound = Local();
                outbound.TcpFlags = 2;
                outbound.DstIsLocalHost = false;
                outbound.CaptureInterfaceId = Adapter;
                outbound.CaptureInterfaceEvidence = "WindowsInterfaceGuid";
                outbound.Destination = $"8.8.{i >> 8}.{i & 255}";
                registry.Communications.Observe(outbound, Now);
            }
            registry.Seal();
            registry.Observe(Arp(mac: "02:11:22:33:FF:FF"), Now.AddSeconds(1));
            var late = Local();
            late.TcpFlags = 2;
            late.DstIsLocalHost = false;
            late.CaptureInterfaceId = Adapter;
            late.CaptureInterfaceEvidence = "WindowsInterfaceGuid";
            late.Destination = "8.8.9.1";
            registry.Communications.Observe(late, Now.AddSeconds(1));
        });
        start.Set();
        await System.Threading.Tasks.Task.WhenAll(readers.Append(writer));
        var final = TrafficCaptureService.SnapshotSessionHealth(registry, null, checkpoints);
        Assert.Equal(new RegistryCapacitySnapshot(2048, 2048, 52), registry.CapacitySnapshot());
        Assert.Equal(new RegistryCapacitySnapshot(2048, 2048, 52), registry.Communications.CapacitySnapshot());
        Assert.Equal(new EnrichmentStorageSnapshot(registry.Communications.CapacitySnapshot(),
            registry.CapacitySnapshot(), checkpoints), final.Storage);
        Assert.Null(final.Tls);
    }


    [Fact]
    public async System.Threading.Tasks.Task Headless_Idle_Service_Stats_Keep_Registry_Identity_And_Empty_Capacity()
    {
        // Exercise the real service GetStats path without opening a capture device.
        // An idle headless instance must not manufacture a running capture session.
        using var service = new TrafficCaptureService(null,
            System.Windows.Threading.Dispatcher.CurrentDispatcher, headless: true);
        var session = service.GetObservedAssetSession();
        Assert.NotEqual(Guid.Empty, session.SessionId);
        Assert.Empty(session.Rows);
        Assert.NotNull(session.Communications);
        Assert.Empty(session.Communications!);

        var readers = System.Linq.Enumerable.Range(0, 4).Select(_ =>
            System.Threading.Tasks.Task.Run(() =>
            {
                for (int i = 0; i < 50; i++)
                {
                    var stats = service.GetStats();
                    Assert.Equal(session.SessionId, stats.RegistrySessionId);
                    Assert.False(stats.RegistryRunPresent);
                    Assert.NotNull(stats.EnrichmentStorage);
                    Assert.Equal(new RegistryCapacitySnapshot(0, 2048, 0),
                        stats.EnrichmentStorage!.Assets);
                    Assert.Equal(new RegistryCapacitySnapshot(0, 2048, 0),
                        stats.EnrichmentStorage!.Destinations);
                    Assert.Null(stats.TlsCapacity);
                    // Snapshot and statistics must agree on the idle session identity.
                    // This also checks that concurrent read paths do not publish
                    // phantom asset or communication observations.
                    var observed = service.GetObservedAssetSession();
                    Assert.Equal(stats.RegistrySessionId, observed.SessionId);
                    Assert.Empty(observed.Rows);
                    Assert.NotNull(observed.Communications);
                    Assert.Empty(observed.Communications!);
                }
            }));
        await System.Threading.Tasks.Task.WhenAll(readers);
        Assert.Equal(session.SessionId, service.GetObservedAssetSession().SessionId);
    }

    [Fact]
    public async System.Threading.Tasks.Task Headless_Stop_Completes_Without_Capture_And_Rejects_Restart()
    {
        // Exercise production shutdown without native capture. Cancellation bounds
        // the wait for background enrichment workers to terminate.
        using var service = new TrafficCaptureService(null,
            System.Windows.Threading.Dispatcher.CurrentDispatcher, headless: true);
        var before = service.GetStats();
        Assert.False(before.RegistryRunPresent);
        using var timeout = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(10));
        await service.StopHeadlessAsync(timeout.Token);
        Assert.Throws<ObjectDisposedException>(() => service.StartHeadlessNpcap(null!));
    }

    [Fact]
    public async System.Threading.Tasks.Task Independent_Headless_Services_Do_Not_Share_Registry_Sessions()
    {
        // A new service must own its own registry, even when neither instance
        // has started native capture. This guards against accidental static
        // session state leaking between headless monitors.
        using var first = new TrafficCaptureService(null,
            System.Windows.Threading.Dispatcher.CurrentDispatcher, headless: true);
        using var second = new TrafficCaptureService(null,
            System.Windows.Threading.Dispatcher.CurrentDispatcher, headless: true);

        var firstSession = first.GetObservedAssetSession();
        var secondSession = second.GetObservedAssetSession();
        Assert.NotEqual(Guid.Empty, firstSession.SessionId);
        Assert.NotEqual(Guid.Empty, secondSession.SessionId);
        Assert.NotEqual(firstSession.SessionId, secondSession.SessionId);
        Assert.Equal(firstSession.SessionId, first.GetStats().RegistrySessionId);
        Assert.Equal(secondSession.SessionId, second.GetStats().RegistrySessionId);
        Assert.False(first.GetStats().RegistryRunPresent);
        Assert.False(second.GetStats().RegistryRunPresent);
        Assert.Empty(firstSession.Rows);
        Assert.Empty(secondSession.Rows);
        Assert.NotNull(firstSession.Communications);
        Assert.Empty(firstSession.Communications!);
        Assert.NotNull(secondSession.Communications);
        Assert.Empty(secondSession.Communications!);

        // Stopping one instance must not invalidate another instance's idle
        // registry, statistics path, or ability to stop independently.
        using var timeout = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(10));
        await first.StopHeadlessAsync(timeout.Token);
        var surviving = second.GetStats();
        Assert.Equal(secondSession.SessionId, surviving.RegistrySessionId);
        Assert.False(surviving.RegistryRunPresent);
        Assert.NotNull(surviving.EnrichmentStorage);
        Assert.Equal(new RegistryCapacitySnapshot(0, 2048, 0), surviving.EnrichmentStorage!.Assets);
        Assert.Equal(new RegistryCapacitySnapshot(0, 2048, 0), surviving.EnrichmentStorage!.Destinations);
        Assert.Equal(secondSession.SessionId, second.GetObservedAssetSession().SessionId);

        // Verify that stopping the first instance does not destabilize concurrent
        // statistics and registry reads on the still-live second instance.
        var readers = System.Linq.Enumerable.Range(0, 4).Select(_ =>
            System.Threading.Tasks.Task.Run(() =>
            {
                for (int i = 0; i < 50; i++)
                {
                    var stats = second.GetStats();
                    var observed = second.GetObservedAssetSession();
                    Assert.Equal(secondSession.SessionId, stats.RegistrySessionId);
                    Assert.Equal(stats.RegistrySessionId, observed.SessionId);
                    Assert.False(stats.RegistryRunPresent);
                    Assert.NotNull(stats.EnrichmentStorage);
                    Assert.Equal(new RegistryCapacitySnapshot(0, 2048, 0), stats.EnrichmentStorage!.Assets);
                    Assert.Equal(new RegistryCapacitySnapshot(0, 2048, 0), stats.EnrichmentStorage!.Destinations);
                    Assert.Empty(observed.Rows);
                    Assert.NotNull(observed.Communications);
                    Assert.Empty(observed.Communications!);
                }
            }));
        await System.Threading.Tasks.Task.WhenAll(readers);
        // A newly constructed monitor after peer shutdown must receive a
        // fresh registry identity without altering the surviving monitor.
        using (var replacement = new TrafficCaptureService(null,
            System.Windows.Threading.Dispatcher.CurrentDispatcher, headless: true))
        {
            var replacementSession = replacement.GetObservedAssetSession();
            Assert.NotEqual(firstSession.SessionId, replacementSession.SessionId);
            Assert.NotEqual(secondSession.SessionId, replacementSession.SessionId);
            Assert.Equal(replacementSession.SessionId, replacement.GetStats().RegistrySessionId);
            Assert.Empty(replacementSession.Rows);
            Assert.NotNull(replacementSession.Communications);
            Assert.Empty(replacementSession.Communications!);
            Assert.Equal(secondSession.SessionId, second.GetStats().RegistrySessionId);
        }
        await second.StopHeadlessAsync(timeout.Token);
    }

    [Fact]
    public void Full_Registries_Still_Update_Existing_Evidence_Without_Inflating_Rejections()
    {
        // Capacity limits distinct identities, not subsequent evidence for retained identities.
        var registry = new ObservedAssetRegistry(Now);
        for (int i = 0; i < 2048; i++)
        {
            registry.Observe(Arp(mac: $"02:11:22:33:{i >> 8:X2}:{i & 255:X2}"), Now);
            var outbound = Local();
            outbound.TcpFlags = 2;
            outbound.DstIsLocalHost = false;
            outbound.CaptureInterfaceId = Adapter;
            outbound.CaptureInterfaceEvidence = "WindowsInterfaceGuid";
            outbound.Destination = $"8.8.{i >> 8}.{i & 255}";
            registry.Communications.Observe(outbound, Now);
        }

        var existingOutbound = Local();
        existingOutbound.TcpFlags = 2;
        existingOutbound.DstIsLocalHost = false;
        existingOutbound.CaptureInterfaceId = Adapter;
        existingOutbound.CaptureInterfaceEvidence = "WindowsInterfaceGuid";
        existingOutbound.Destination = "8.8.0.0";
        registry.Observe(Arp(mac: "02:11:22:33:00:00"), Now.AddMinutes(1));
        registry.Communications.Observe(existingOutbound, Now.AddMinutes(1));
        Assert.Equal(2L, Assert.Single(registry.Snapshot(), row => row.Mac == "02:11:22:33:00:00").Observations);
        Assert.Equal(2L, Assert.Single(registry.Communications.Snapshot(),
            row => row.Destination == "8.8.0.0").Observations);
        Assert.Equal(new RegistryCapacitySnapshot(2048, 2048, 0), registry.CapacitySnapshot());
        Assert.Equal(new RegistryCapacitySnapshot(2048, 2048, 0), registry.Communications.CapacitySnapshot());

        registry.Observe(Arp(mac: "02:11:22:33:08:00"), Now.AddMinutes(2));
        existingOutbound.Destination = "8.8.8.0";
        registry.Communications.Observe(existingOutbound, Now.AddMinutes(2));
        var final = TrafficCaptureService.SnapshotSessionHealth(registry, null,
            new CheckpointHealthSnapshot(0, 0, null));
        Assert.Equal(new RegistryCapacitySnapshot(2048, 2048, 1), final.Storage.Assets);
        Assert.Equal(new RegistryCapacitySnapshot(2048, 2048, 1), final.Storage.Destinations);
        registry.Seal();
        registry.Observe(Arp(mac: "02:11:22:33:08:01"), Now.AddMinutes(3));
        existingOutbound.Destination = "8.8.8.1";
        registry.Communications.Observe(existingOutbound, Now.AddMinutes(3));
        Assert.Equal(final.Storage, TrafficCaptureService.SnapshotSessionHealth(registry, null,
            new CheckpointHealthSnapshot(0, 0, null)).Storage);
    }
}

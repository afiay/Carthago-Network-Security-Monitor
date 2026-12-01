// SPDX-License-Identifier: MIT
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Carthago.Models;
using Carthago.Services;
using PacketDotNet;
using Xunit;

namespace Carthago.Tests;

public sealed class PortableFrameOutcomeTests
{
    private static readonly DateTime Now = new(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
    private static PortablePacketProcessor Processor() => new(() => Now);

    // Independent synthetic header fixtures; no capture driver or rule activation.
    private static byte[] Ethernet(ushort etherType, int payloadBytes)
    {
        var bytes = new byte[14 + payloadBytes];
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(12, 2), etherType);
        return bytes;
    }

    private static byte[] Ipv4(byte protocol = 17, int payloadBytes = 8)
    {
        var bytes = new byte[20 + payloadBytes];
        bytes[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(2, 2), (ushort)bytes.Length);
        bytes[8] = 64;
        bytes[9] = protocol;
        bytes[12] = 192; bytes[13] = 0; bytes[14] = 2; bytes[15] = 10;
        bytes[16] = 192; bytes[17] = 0; bytes[18] = 2; bytes[19] = 20;
        if (protocol == 17 && payloadBytes >= 8)
        {
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(20, 2), 12345);
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(22, 2), 9999);
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(24, 2), (ushort)payloadBytes);
        }
        return bytes;
    }

    private static byte[] Ipv6Extensions(int extensionCount, bool fragment)
    {
        var bytes = new byte[40 + extensionCount * 8 + 8];
        bytes[0] = 0x60; bytes[6] = fragment ? (byte)44 : (byte)0; bytes[7] = 64;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(4, 2), (ushort)(bytes.Length - 40));
        for (int i = 0; i < extensionCount; i++)
            bytes[40 + i * 8] = i == extensionCount - 1 ? (byte)17 : (byte)0;
        if (fragment) bytes[43] = 1; // more fragments
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(bytes.Length - 4, 2), 8);
        return bytes;
    }

    private static byte[] Arp(ushort operation = 1)
    {
        var frame = Ethernet(0x0806, 28);
        frame[15] = 1; frame[16] = 8; frame[18] = 6; frame[19] = 4;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(20, 2), operation);
        return frame;
    }

    private static void Reject(byte[] bytes, int link, PortableFrameOutcomeKind expected)
    {
        var outcome = Processor().ObserveFrame(bytes, link);
        Assert.Equal(expected, outcome.Kind);
        Assert.Null(outcome.Record);
        Assert.False(outcome.IncompleteIpRecord);
        // Use a fresh instance; never decode twice on the same stateful processor.
        Assert.Null(Processor().ParseFrame(bytes, link));
    }

    [Fact]
    public void EmptyFrameIsExplicit()
        => Reject(Array.Empty<byte>(), 1, PortableFrameOutcomeKind.EmptyFrame);

    [Fact]
    public void UnsupportedLinkTypeIsNotHeaderFault()
        => Reject(new byte[] { 1 }, 9999, PortableFrameOutcomeKind.UnsupportedLinkType);

    [Fact]
    public void ShortEthernetHeaderIsRejected()
        => Reject(new byte[13], 1, PortableFrameOutcomeKind.LinkHeaderRejected);

    [Fact]
    public void VlanInspectionLimitIsSeparate()
    {
        var frame = Ethernet(0x8100, 9 * 4);
        for (int i = 0; i < 9; i++)
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16 + i * 4, 2), 0x8100);
        Reject(frame, 1, PortableFrameOutcomeKind.LinkInspectionLimit);
    }

    [Fact]
    public void UnsupportedNetworkProtocolIsSeparate()
        => Reject(Ethernet(0x88cc, 8), 1, PortableFrameOutcomeKind.UnsupportedNetworkProtocol);

    [Fact]
    public void TruncatedIpv4HeaderIsRejected()
        => Reject(new byte[] { 0x45 }, 101, PortableFrameOutcomeKind.NetworkHeaderRejected);

    [Fact]
    public void InvalidIpv4HeaderLengthIsRejected()
    {
        var bytes = Ipv4(); bytes[0] = 0x44;
        Reject(bytes, 101, PortableFrameOutcomeKind.NetworkHeaderRejected);
    }

    [Fact]
    public void Ipv4FragmentExclusionIsNotParserFailure()
    {
        var bytes = Ipv4(); bytes[6] = 0x20;
        Reject(bytes, 101, PortableFrameOutcomeKind.FragmentExcluded);
    }

    [Fact]
    public void Ipv6FragmentExclusionIsNotParserFailure()
        => Reject(Ipv6Extensions(1, true), 101, PortableFrameOutcomeKind.FragmentExcluded);

    [Fact]
    public void Ipv6ExtensionLimitIsSeparate()
        => Reject(Ipv6Extensions(17, false), 101, PortableFrameOutcomeKind.NetworkInspectionLimit);

    [Fact]
    public void TruncatedArpHeaderIsRejected()
        => Reject(Ethernet(0x0806, 27), 1, PortableFrameOutcomeKind.ArpHeaderRejected);

    [Fact]
    public void UnsupportedArpFormatIsSeparate()
        => Reject(Ethernet(0x0806, 28), 1, PortableFrameOutcomeKind.UnsupportedArpFormat);

    [Fact]
    public void UnsupportedArpOperationIsSeparate()
        => Reject(Arp(3), 1, PortableFrameOutcomeKind.UnsupportedArpOperation);

    [Fact]
    public void UnsupportedTransportIsSeparate()
        => Reject(Ipv4(47), 101, PortableFrameOutcomeKind.UnsupportedTransportProtocol);

    [Fact]
    public void ShortUdpHeaderIsRejected()
        => Reject(Ipv4(17, 7), 101, PortableFrameOutcomeKind.TransportHeaderRejected);

    [Fact]
    public void InvalidUdpLengthIsRejected()
    {
        var bytes = Ipv4(); bytes[25] = 7;
        Reject(bytes, 101, PortableFrameOutcomeKind.TransportHeaderRejected);
    }

    [Fact]
    public void ValidArpStillProducesRecord()
    {
        var outcome = Processor().ObserveFrame(Arp(), 1);
        Assert.Equal(PortableFrameOutcomeKind.RecordProduced, outcome.Kind);
        Assert.NotNull(outcome.Record);
        Assert.Equal("ARP", outcome.Record!.Protocol);
        Assert.False(outcome.IncompleteIpRecord);
    }

    [Fact]
    public void ValidUdpPreservesLegacyRecord()
    {
        var bytes = Ipv4();
        var outcome = Processor().ObserveFrame(bytes, 101);
        var legacy = Processor().ParseFrame(bytes, 101);
        Assert.Equal(PortableFrameOutcomeKind.RecordProduced, outcome.Kind);
        Assert.NotNull(outcome.Record);
        Assert.NotNull(legacy);
        Assert.Equal(legacy!.Protocol, outcome.Record!.Protocol);
        Assert.Equal(legacy.Source, outcome.Record.Source);
        Assert.Equal(legacy.DestinationPort, outcome.Record.DestinationPort);
        Assert.Equal(legacy.Info, outcome.Record.Info);
        Assert.False(outcome.IncompleteIpRecord);
    }

    [Fact]
    public void IncompleteIpRecordIsNotPromotedToCompleteDecode()
    {
        var bytes = Ipv4(); bytes[3] = 36; // declared IP length exceeds capture
        var outcome = Processor().ObserveFrame(bytes, 101);
        Assert.Equal(PortableFrameOutcomeKind.RecordProduced, outcome.Kind);
        Assert.NotNull(outcome.Record);
        Assert.True(outcome.IncompleteIpRecord);
    }

    [Fact]
    public void SwallowedOuterExceptionHasExplicitDisposition()
    {
        var logs = new List<bool>();
        var processor = new PortablePacketProcessor(() => Now,
            displayNow: () => throw new InvalidOperationException("Synthetic display fault"),
            diagnostic: (isApplication, _) => logs.Add(isApplication));
        var outcome = processor.ObserveFrame(Ipv4(), 101);
        Assert.Equal(PortableFrameOutcomeKind.InternalProcessingException, outcome.Kind);
        Assert.Null(outcome.Record);
        Assert.Equal(new[] { false }, logs);
    }

    [Fact]
    public void CaughtApplicationFaultRetainsRecordAndDistinctDisposition()
    {
        var logs = new List<bool>();
        // Complete IPv4 UDP reaches TFTP observer's clock inside the L7 boundary.
        var processor = new PortablePacketProcessor(() => throw new InvalidOperationException("Synthetic clock fault"),
            displayNow: () => Now, diagnostic: (isApplication, _) => logs.Add(isApplication));
        var outcome = processor.ObserveFrame(Ipv4(), 101);
        Assert.Equal(PortableFrameOutcomeKind.RecordProducedWithApplicationFault, outcome.Kind);
        Assert.NotNull(outcome.Record);
        Assert.Equal("UDP", outcome.Record!.Protocol);
        Assert.Equal(new[] { true }, logs);
    }

    [Fact]
    public void AdapterRetainsCoreFaultWithoutChangingLegacyAggregate()
    {
        var outcome = NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => new(PortableFrameOutcomeKind.InternalProcessingException, null));
        Assert.Equal(NpcapParseOutcomeKind.ProcessorReturnedNoRecord, outcome.Kind);
        Assert.Equal(PortableFrameOutcomeKind.InternalProcessingException, outcome.CoreKind);
        Assert.Null(outcome.Error);
    }

    [Fact]
    public void AdapterRejectsInconsistentCoreDisposition()
    {
        var outcome = NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => new(PortableFrameOutcomeKind.RecordProduced, null));
        Assert.Equal(NpcapParseOutcomeKind.ProcessorException, outcome.Kind);
        Assert.Null(outcome.CoreKind);
        Assert.IsType<InvalidOperationException>(outcome.Error);
    }

    [Fact]
    public void CoreBreakdownDoesNotDoubleCountAndSnapshotsRemainIndependent()
    {
        var owner = new NpcapParserDiagnostics(Guid.NewGuid());
        var record = new TrafficRecord();
        owner.RecordObservation(NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => new(PortableFrameOutcomeKind.RecordProducedWithApplicationFault, record, true)));
        owner.RecordObservation(NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => new(PortableFrameOutcomeKind.FragmentExcluded, null)));
        owner.RecordObservation(NpcapParseOutcome.ObserveCoreFrame(null, LinkLayers.Ethernet,
            (_, _) => throw new InvalidOperationException()));
        owner.RecordPostParseException();
        var before = owner.Snapshot();
        Assert.Equal(3m, before.CompletedObservations);
        Assert.Equal(2L, before.CoreOutcomes.Values.Sum());
        Assert.Equal(1L, before.IncompleteIpRecords);
        Assert.Equal(1L, before.PostParseExceptions);
        Assert.Equal(1L, before.Parsed);
        Assert.Equal(1L, before.ProcessorReturnedNoRecord);
        owner.RecordObservation(NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => new(PortableFrameOutcomeKind.FragmentExcluded, null)));
        Assert.Equal(1L, before.CoreOutcomes["FragmentExcluded"]);
        Assert.Equal(2L, owner.Snapshot().CoreOutcomes["FragmentExcluded"]);
        Assert.Throws<NotSupportedException>(() =>
            ((IDictionary<string, long>)before.CoreOutcomes).Add("fake", 1));
    }

    [Fact]
    public void ConcurrentCoreBreakdownReconcilesWithAdapterPopulation()
    {
        var owner = new NpcapParserDiagnostics(Guid.NewGuid());
        Parallel.For(0, 1000, i =>
        {
            var outcome = NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
                (_, _) => new(i % 2 == 0 ? PortableFrameOutcomeKind.FragmentExcluded :
                    PortableFrameOutcomeKind.TransportHeaderRejected, null));
            owner.RecordObservation(outcome);
        });
        var snapshot = owner.Snapshot();
        Assert.Equal(1000m, snapshot.CompletedObservations);
        Assert.Equal(1000L, snapshot.ProcessorReturnedNoRecord);
        Assert.Equal(500L, snapshot.CoreOutcomes["FragmentExcluded"]);
        Assert.Equal(500L, snapshot.CoreOutcomes["TransportHeaderRejected"]);
    }
}

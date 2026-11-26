// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Carthago.Services;
using Xunit;

namespace Carthago.Tests
{
    public sealed class ThreatFeedRefreshReliabilityTests
    {
        private static List<ThreatIndicator> Sample() => new()
        {
            new ThreatIndicator("demo.invalid", IndicatorKind.Host, "test",
                DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)
        };

        [Fact]
        public async Task EmptyResponseDoesNotPublishOrAdvanceCheckpoint()
        {
            using var gate = new SemaphoreSlim(1, 1);
            var published = false;
            await ThreatFeedService.ApplyRefreshAsync<int>(gate,
                _ => Task.FromResult((new List<ThreatIndicator>(), 42)),
                (_, _) => published = true, CancellationToken.None);
            Assert.False(published);
            Assert.Equal(1, gate.CurrentCount);
        }

        [Fact]
        public async Task NonEmptyResponsePublishesIndicatorsAndCheckpoint()
        {
            using var gate = new SemaphoreSlim(1, 1);
            var indicators = Sample();
            var published = 0;
            await ThreatFeedService.ApplyRefreshAsync<int>(gate,
                _ => Task.FromResult((indicators, 42)),
                (items, state) =>
                {
                    Assert.Same(indicators, items);
                    published = state;
                }, CancellationToken.None);
            Assert.Equal(42, published);
        }

        [Fact]
        public async Task FailedFetchDoesNotPublishAndReleasesGate()
        {
            using var gate = new SemaphoreSlim(1, 1);
            var published = false;
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                ThreatFeedService.ApplyRefreshAsync<int>(gate,
                    _ => Task.FromException<(List<ThreatIndicator>, int)>(
                        new InvalidOperationException("offline")),
                    (_, _) => published = true, CancellationToken.None));
            Assert.False(published);
            Assert.Equal(1, gate.CurrentCount);
        }

        [Fact]
        public async Task CancellationAfterFetchDoesNotPublish()
        {
            using var gate = new SemaphoreSlim(1, 1);
            using var cts = new CancellationTokenSource();
            var published = false;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                ThreatFeedService.ApplyRefreshAsync<int>(gate,
                    _ =>
                    {
                        cts.Cancel();
                        return Task.FromResult((Sample(), 42));
                    },
                    (_, _) => published = true, cts.Token));
            Assert.False(published);
            Assert.Equal(1, gate.CurrentCount);
        }

        [Fact]
        public async Task OverlappingRefreshesFetchAndPublishInOrder()
        {
            using var gate = new SemaphoreSlim(1, 1);
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var events = new List<string>();
            var first = ThreatFeedService.ApplyRefreshAsync<int>(gate,
                async _ =>
                {
                    events.Add("fetch1");
                    await release.Task;
                    return (Sample(), 1);
                },
                (_, _) => events.Add("publish1"), CancellationToken.None);
            var second = ThreatFeedService.ApplyRefreshAsync<int>(gate,
                _ =>
                {
                    events.Add("fetch2");
                    return Task.FromResult((Sample(), 2));
                },
                (_, _) => events.Add("publish2"), CancellationToken.None);
            try
            {
                Assert.Equal(new[] { "fetch1" }, events);
            }
            finally
            {
                release.TrySetResult(true);
                await Task.WhenAll(first, second);
            }
            Assert.Equal(new[] { "fetch1", "publish1", "fetch2", "publish2" }, events);
        }
    }
}

// SPDX-License-Identifier: MIT
using Carthago.Services.ProtocolIntelligence;
using Xunit;

namespace Carthago.Tests.ProtocolIntelligence
{
    public sealed class MqttAnonymousConnectInspectorTests
    {
        private static readonly byte[] Connect = { 0x10, 0x0d, 0, 4, 77, 81, 84, 84, 4, 2, 0, 30, 0, 1, 65 };
        private static readonly byte[] Accepted = { 0x20, 2, 0, 0 };

        [Fact]
        public void CompleteAnonymousExchangeRecordsOnlyBrokerOutcome()
        {
            Assert.True(MqttAnonymousConnectInspector.TryInspect(Connect, Accepted, true, out var result));
            Assert.True(result.BrokerAccepted);
            Assert.Equal((byte)0, result.ReturnCode);
        }

        [Fact]
        public void RejectedBrokerOutcomeIsNotAcceptance()
        {
            Assert.True(MqttAnonymousConnectInspector.TryInspect(Connect, new byte[] { 0x20, 2, 0, 5 }, true, out var result));
            Assert.False(result.BrokerAccepted);
        }

        [Fact]
        public void UntrustedOrIncompleteCaptureFailsClosed()
        {
            Assert.False(MqttAnonymousConnectInspector.TryInspect(Connect, Accepted, false, out _));
            Assert.False(MqttAnonymousConnectInspector.TryInspect(Connect.AsSpan(0, 14), Accepted, true, out _));
        }

        [Fact]
        public void CredentialFlagsAndTrailingBytesCannotMasqueradeAsAnonymous()
        {
            var credentials = (byte[])Connect.Clone();
            credentials[9] = 0x82;
            Assert.False(MqttAnonymousConnectInspector.TryInspect(credentials, Accepted, true, out _));
            Assert.False(MqttAnonymousConnectInspector.TryInspect(new byte[] { 0x10, 0x0e, 0, 4, 77, 81, 84, 84, 4, 2, 0, 30, 0, 1, 65, 66 }, Accepted, true, out _));
        }

        [Fact]
        public void InvalidConnackAndSessionFlagsFailClosed()
        {
            Assert.False(MqttAnonymousConnectInspector.TryInspect(Connect, new byte[] { 0x20, 2, 1, 0 }, true, out _));
            Assert.False(MqttAnonymousConnectInspector.TryInspect(Connect, new byte[] { 0x20, 2, 0, 6 }, true, out _));
        }
        [Fact]
        public void SessionPresentMustAgreeWithCleanSessionAndSuccessfulConnack()
        {
            Assert.False(MqttAnonymousConnectInspector.TryInspect(Connect, new byte[] { 0x20, 2, 1, 0 }, true, out _));
            Assert.False(MqttAnonymousConnectInspector.TryInspect(Connect, new byte[] { 0x20, 2, 1, 5 }, true, out _));
            Assert.False(MqttAnonymousConnectInspector.TryInspect(Connect, new byte[] { 0x20, 2, 2, 0 }, true, out _));
            var persistent = (byte[])Connect.Clone();
            persistent[9] = 0; // clean-session=false; existing session may be resumed
            Assert.True(MqttAnonymousConnectInspector.TryInspect(persistent, new byte[] { 0x20, 2, 1, 0 }, true, out var result));
            Assert.True(result.BrokerAccepted);
        }

        [Theory]
        [InlineData(0, 0, 0, true, true)]
        [InlineData(0, 1, 0, true, true)]
        [InlineData(0, 0, 5, true, false)]
        [InlineData(0, 1, 5, false, false)]
        [InlineData(2, 0, 0, true, true)]
        [InlineData(2, 1, 0, false, false)]
        [InlineData(2, 0, 5, true, false)]
        [InlineData(2, 1, 5, false, false)]
        [InlineData(0, 2, 0, false, false)]
        public void SessionFlagMatrix(int connectFlags, int ackFlags, int returnCode,
            bool valid, bool accepted)
        {
            var connect = (byte[])Connect.Clone();
            connect[9] = (byte)connectFlags;
            Assert.Equal(valid, MqttAnonymousConnectInspector.TryInspect(connect,
                new byte[] { 0x20, 2, (byte)ackFlags, (byte)returnCode }, true, out var result));
            Assert.Equal(accepted, result.BrokerAccepted);
            if (valid) Assert.Equal((byte)returnCode, result.ReturnCode);
        }

        [Fact]
        public void InvalidUtf8OrNulClientIdCannotBeAccepted()
        {
            var invalidUtf8 = (byte[])Connect.Clone();
            invalidUtf8[14] = 0xff;
            Assert.False(MqttAnonymousConnectInspector.TryInspect(invalidUtf8, Accepted, true, out _));
            var nul = (byte[])Connect.Clone();
            nul[14] = 0;
            Assert.False(MqttAnonymousConnectInspector.TryInspect(nul, Accepted, true, out _));
        }
    }
}

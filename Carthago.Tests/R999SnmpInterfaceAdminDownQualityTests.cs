// SPDX-License-Identifier: MIT
using System.Threading.Tasks;
using Carthago.Engine.Rules.Expansion;
using Carthago.Models;
using Xunit;

namespace Carthago.Tests;

public sealed class R999SnmpInterfaceAdminDownQualityTests
{
    private const string Primary="30340201000411505249564154452D434F4D4D554E495459A31C0201010201000201003011300F060A2B060102010202010701020102";
    private const string Secondary="30390201010411505249564154452D434F4D4D554E495459A3210202008002010002010030153013060E2B060102010202010787FFFFFF7F020102";
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task PositiveWireAndNonconvergence(bool secondary)
        => IndustrialBatchRuleAssertions.Positive(new R999_PublicSnmpInterfaceAdminDownRule(),IndustrialBatchOperation.SnmpInterfaceAdminDown,161,false,false,secondary?Secondary:Primary);

    [Theory]
    [InlineData("other-oid","30320201010411505249564154452D434F4D4D554E495459A31A020101020100020100300F300D06082B06010201040100020102")]
    [InlineData("ordinary-value","30340201010411505249564154452D434F4D4D554E495459A31C0201010201000201003011300F060A2B060102010202010701020101")]
    [InlineData("testing-value","30340201010411505249564154452D434F4D4D554E495459A31C0201010201000201003011300F060A2B060102010202010701020103")]
    [InlineData("wrong-type","30340201010411505249564154452D434F4D4D554E495459A31C0201010201000201003011300F060A2B060102010202010701040102")]
    [InlineData("noncanonical-value","30350201010411505249564154452D434F4D4D554E495459A31D02010102010002010030123010060A2B06010201020201070102020002")]
    [InlineData("get","30330201010411505249564154452D434F4D4D554E495459A01B0201010201000201003010300E060A2B0601020102020107010500")]
    [InlineData("response","30340201010411505249564154452D434F4D4D554E495459A21C0201010201000201003011300F060A2B060102010202010701020102")]
    [InlineData("version-three","30340201030411505249564154452D434F4D4D554E495459A31C0201010201000201003011300F060A2B060102010202010701020102")]
    [InlineData("error","30340201010411505249564154452D434F4D4D554E495459A31C0201010201010201003011300F060A2B060102010202010701020102")]
    [InlineData("index","30340201010411505249564154452D434F4D4D554E495459A31C0201010201000201013011300F060A2B060102010202010701020102")]
    [InlineData("noncanonical-id","30350201010411505249564154452D434F4D4D554E495459A31D020200010201000201003011300F060A2B060102010202010701020102")]
    [InlineData("empty-community","30230201010400A31C0201010201000201003011300F060A2B060102010202010701020102")]
    [InlineData("extra-binding","30430201010411505249564154452D434F4D4D554E495459A32B0201010201000201003020300F060A2B060102010202010701020102300D06082B06010201040100020102")]
    [InlineData("index-zero","30340201010411505249564154452D434F4D4D554E495459A31C0201010201000201003011300F060A2B060102010202010700020102")]
    [InlineData("extra-arc","30350201010411505249564154452D434F4D4D554E495459A31D02010102010002010030123010060B2B06010201020201070101020102")]
    [InlineData("index-overflow","30380201010411505249564154452D434F4D4D554E495459A32002010102010002010030153013060E2B06010201020201078880808000020102")]
    [InlineData("noncanonical-index","30350201010411505249564154452D434F4D4D554E495459A31D02010102010002010030123010060B2B06010201020201078001020102")]
    public Task CompleteAlternativeWireNegative(string name,string hex)
    {
        // Preserve the descriptive theory identity and reject unnamed fixtures.
        Assert.False(string.IsNullOrWhiteSpace(name));
        return IndustrialBatchRuleAssertions.Negative(new R999_PublicSnmpInterfaceAdminDownRule(),IndustrialBatchOperation.SnmpInterfaceAdminDown,161,false,false,IndustrialBatchWireFixtures.Decode(hex));
    }

    [Theory]
    [InlineData("truncated")]
    [InlineData("trailing")]
    [InlineData("coalesced")]
    [InlineData("empty")]
    [InlineData("wrong-port")]
    [InlineData("wrong-source-port")]
    [InlineData("private-source")]
    [InlineData("public-destination")]
    [InlineData("ip-incomplete")]
    [InlineData("ip-fragment")]
    [InlineData("wrong-transport")]
    [InlineData("udp-length")]
    public Task ScopeTransportAndCaptureNegative(string variant)
        => IndustrialBatchRuleAssertions.Negative(new R999_PublicSnmpInterfaceAdminDownRule(),IndustrialBatchOperation.SnmpInterfaceAdminDown,161,false,false,IndustrialBatchWireFixtures.Decode(Primary),variant);

    [Fact]
    public Task CaptureProofCooldownAndIsolation()
        => IndustrialBatchRuleAssertions.ProofAndState(()=>new R999_PublicSnmpInterfaceAdminDownRule(),IndustrialBatchOperation.SnmpInterfaceAdminDown,161,false,false,Primary);
}

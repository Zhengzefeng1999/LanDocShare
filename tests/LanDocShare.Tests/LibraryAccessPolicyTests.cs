using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

public sealed class LibraryAccessPolicyTests
{
    [Fact]
    public void LibraryScopesAreRestrictedByTheirOwnPolicyAndTheWorkspaceScope()
    {
        var temp = Directory.CreateTempSubdirectory("landoc_access_");
        try
        {
            var cfg = new WorkspaceConfig
            {
                DefaultScope = ShareScope.Lan,
                Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["198.51.100.0/24"] },
                AllowedPeers = [new AuthorizedPeer { Name = "同事", StaticIps = ["198.51.100.7"] }]
            };
            using var fence = new IntranetFenceService(() => cfg);
            var auth = new PeerAuthService(() => cfg, fence, NodeIdentityStore.LoadOrCreate(temp.FullName));
            var people = new LibraryProfile { Scope = ShareScope.People };
            var lan = new LibraryProfile { Scope = ShareScope.Lan };
            var local = new LibraryProfile { Scope = ShareScope.LocalOnly };
            var disabled = new LibraryProfile { Scope = ShareScope.Lan, Enabled = false };

            bool CanRead(string ip, LibraryProfile library) => auth.Authorize(ip, "GET", "/api/search", null, null, null, null, library).Allowed;

            Assert.True(CanRead("198.51.100.7", people));
            Assert.False(CanRead("198.51.100.8", people));
            Assert.True(CanRead("198.51.100.8", lan));
            Assert.False(CanRead("198.51.100.7", local));
            Assert.False(CanRead("198.51.100.7", disabled));

            cfg.DefaultScope = ShareScope.People;
            Assert.False(CanRead("198.51.100.8", lan));
            Assert.True(CanRead("198.51.100.7", lan));

            var custom = new LibraryProfile
            {
                Scope = ShareScope.Lan,
                UseCustomAccess = true,
                CustomAllowedPeers = [new AuthorizedPeer { Name = "自定义同事", StaticIps = ["198.51.100.9"] }]
            };
            Assert.True(CanRead("198.51.100.9", custom));
            Assert.False(CanRead("198.51.100.7", custom));

            cfg.DefaultScope = ShareScope.LocalOnly;
            Assert.False(CanRead("198.51.100.7", lan));
            Assert.True(CanRead("127.0.0.1", local));
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task FederatedLocalResultsFollowTheCallersLibraryAccess()
    {
        var temp = Directory.CreateTempSubdirectory("landoc_federation_");
        try
        {
            var shared = new LibraryProfile { Id = "shared", Name = "共享知识库", Scope = ShareScope.Lan, DataDir = Path.Combine(temp.FullName, "shared") };
            var privateLibrary = new LibraryProfile { Id = "private", Name = "本机知识库", Scope = ShareScope.LocalOnly, DataDir = Path.Combine(temp.FullName, "private") };
            var cfg = new WorkspaceConfig
            {
                DefaultScope = ShareScope.Lan,
                Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["198.51.100.0/24"] },
                Libraries = [shared, privateLibrary]
            };
            using var fence = new IntranetFenceService(() => cfg);
            var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(temp.FullName, "identity"));
            var auth = new PeerAuthService(() => cfg, fence, identity);
            using var publicIndex = new LibraryIndex(shared);
            using var privateIndex = new LibraryIndex(privateLibrary);
            publicIndex.UpsertDocument("共享.md", "共享报告", "md", "", 10, 1, "这是共享报告的示例正文。");
            privateIndex.UpsertDocument("本机.md", "本机报告", "md", "", 10, 1, "这是本机报告的示例正文。");
            (LibraryProfile Profile, LibraryIndex Index)[] allLibraries = [(shared, publicIndex), (privateLibrary, privateIndex)];
            using var federation = new DiscoveryAndFederationService(() => cfg, fence, identity, () => (8766, 2, shared.Name));

            var visibleToVisitor = allLibraries.Where(l =>
                auth.Authorize("198.51.100.8", "GET", "/api/search", null, null, null, null, l.Profile).Allowed).ToList();
            var visitorNode = federation.GetCurrentNode(false, shared.Name, visibleToVisitor.Count);
            var visitor = await federation.SearchAcrossLibrariesAsync(visitorNode, visibleToVisitor, false, "示例正文");
            Assert.Equal(shared.Id, Assert.Single(visitor.Results).LibId);

            var ownerNode = federation.GetCurrentNode(true, shared.Name, allLibraries.Length);
            var owner = await federation.SearchAcrossLibrariesAsync(ownerNode, allLibraries, true, "示例正文");
            Assert.Equal(new[] { privateLibrary.Id, shared.Id }, owner.Results.Select(r => r.LibId).Order().ToArray());
            Assert.All(owner.Results, r => Assert.True(r.IsSelf));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            temp.Delete(recursive: true);
        }
    }
}

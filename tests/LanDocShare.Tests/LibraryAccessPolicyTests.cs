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
    public void LibraryScopesAreRestrictedByDepartmentRosterAndLocalOnly()
    {
        var temp = Directory.CreateTempSubdirectory("landoc_access_");
        try
        {
            var deptRoster = new List<AuthorizedPeer>
            {
                new() { Name = "防洪同事", Department = "防洪减灾所", StaticIps = ["198.51.100.7"] },
                new() { Name = "综合同事", Department = "综合所", StaticIps = ["198.51.100.8"] }
            };
            var cfg = new WorkspaceConfig
            {
                DefaultScope = ShareScope.Department,
                Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["198.51.100.0/24"] }
            };
            using var fence = new IntranetFenceService(() => cfg);
            var identity = NodeIdentityStore.LoadOrCreate(temp.FullName);
            var auth = new PeerAuthService(() => cfg, fence, identity, getDepartmentPeers: () => deptRoster);

            var deptLib = new LibraryProfile { Scope = ShareScope.Department };
            var localLib = new LibraryProfile { Scope = ShareScope.LocalOnly };
            var disabledLib = new LibraryProfile { Scope = ShareScope.Department, Enabled = false };
#pragma warning disable CS0618
            var legacyLanLib = new LibraryProfile { Scope = ShareScope.Lan };
            var legacyPeopleLib = new LibraryProfile { Scope = ShareScope.People };
#pragma warning restore CS0618

            bool CanRead(string ip, LibraryProfile library, string? adminToken = null) => auth.Authorize(ip, "GET", "/api/search", null, adminToken, null, null, library).Allowed;

            // 部门共享：中心名单内不同专业所同事均可访问，名单外 IP 拦截
            Assert.True(CanRead("198.51.100.7", deptLib));
            Assert.True(CanRead("198.51.100.8", deptLib));
            Assert.False(CanRead("198.51.100.99", deptLib));
            Assert.False(CanRead("198.51.100.7", localLib));
            Assert.False(CanRead("198.51.100.7", disabledLib));

            // 已废弃的 Lan / People 不再放行（默认 fail-closed）
            Assert.False(CanRead("198.51.100.7", legacyLanLib));
            Assert.False(CanRead("198.51.100.7", legacyPeopleLib));

            // 即使 DefaultScope 为 LocalOnly，单库设为 Department 仍直接生效；开启全局暂停开关后所有外部同事立即拦截，
            // 本机 loopback 带管理令牌（库主工作台）仍可读；第十轮 T1：回环不再自动等于库主，不带令牌按普通访客拦截
            cfg.DefaultScope = ShareScope.LocalOnly;
            Assert.True(CanRead("198.51.100.7", deptLib));
            cfg.Paused = true;
            Assert.False(CanRead("198.51.100.7", deptLib));
            Assert.False(CanRead("127.0.0.1", localLib));
            Assert.True(CanRead("127.0.0.1", localLib, identity.LocalAdminToken));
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
            var deptRoster = new List<AuthorizedPeer>
            {
                new() { Name = "综合同事", Department = "综合所", StaticIps = ["198.51.100.8"] }
            };
            var shared = new LibraryProfile { Id = "shared", Name = "共享知识库", Scope = ShareScope.Department, DataDir = Path.Combine(temp.FullName, "shared") };
            var privateLibrary = new LibraryProfile { Id = "private", Name = "本机知识库", Scope = ShareScope.LocalOnly, DataDir = Path.Combine(temp.FullName, "private") };
            var cfg = new WorkspaceConfig
            {
                DefaultScope = ShareScope.Department,
                Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["198.51.100.0/24"] },
                Libraries = [shared, privateLibrary]
            };
            using var fence = new IntranetFenceService(() => cfg);
            var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(temp.FullName, "identity"));
            var auth = new PeerAuthService(() => cfg, fence, identity, getDepartmentPeers: () => deptRoster);
            using var publicIndex = new LibraryIndex(shared);
            using var privateIndex = new LibraryIndex(privateLibrary);
            publicIndex.UpsertDocument("共享.md", "共享报告", "md", "", 10, 1, "这是共享报告的示例正文。");
            privateIndex.UpsertDocument("本机.md", "本机报告", "md", "", 10, 1, "这是本机报告的示例正文。");
            (LibraryProfile Profile, LibraryIndex Index)[] allLibraries = [(shared, publicIndex), (privateLibrary, privateIndex)];
            using var federation = new DiscoveryAndFederationService(() => cfg, fence, identity, () => (8766, 2, shared.Name), getDeptPeers: () => deptRoster);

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

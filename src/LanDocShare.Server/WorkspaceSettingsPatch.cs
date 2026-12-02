using LanDocShare.Core.Models;
using LanDocShare.Core.Network;

namespace LanDocShare.Server;

internal sealed class WorkspaceSettingsPatch
{
    public string? OwnerName { get; init; }
    public string? Department { get; init; }
    public bool? Paused { get; init; }
    public ShareScope? DefaultScope { get; init; }
    public bool? StrictStaticIpOnly { get; init; }
    public bool? AllowIntranetHttpPairing { get; init; }
    public string? RegistryUrl { get; init; }
    public string? BackupRegistryUrlsText { get; init; }
    public List<string>? BackupRegistryUrls { get; init; }
    public bool? EnableLanDiscovery { get; init; }
    public bool? OcrScannedPdfs { get; init; }
    public bool? IdleOnlyHeavyConversion { get; init; }
    public string? AcrobatToolDir { get; init; }

    // v1.3.2 #4：「大文件转换上限」（普通成员作为本机库主也可以修改自己的本机转换上限，不要求中心管理员）。
    // 非法值按合法范围裁剪（不是报错）：设置页输入任意数字都能落回合法区间。
    public int? MaxPdfTextMb { get; init; }
    public int? MaxPdfOcrMb { get; init; }
    public int? MaxOfficeDocMb { get; init; }
    public int? MaxLegacyOfficeMb { get; init; }
    public int? MaxPlainTextMb { get; init; }
    public int? MaxFlatOpcMillionChars { get; init; }
    public bool? Autostart { get; init; }
    public FenceSettingsPatch? Fence { get; init; }
    public bool? EnableHubServer { get; init; }
    public int? HubPort { get; init; }
    public bool? HubRosterPublic { get; init; }
    public string? HubPackageZipPath { get; init; }
    public string? HubCertPath { get; init; }
    public string? HubCertPassword { get; init; }

    public (WorkspaceConfig? Config, string? Field, string? Error) Prepare(
        WorkspaceConfig current,
        bool isAdmin = true,
        bool isSuperAdmin = true)
    {
        if (DefaultScope is { } scope && !Enum.IsDefined(scope))
            return (null, "defaultScope", "共享范围无效。");
        if (DefaultScope is { } legacy && legacy.IsLegacyScope())
            return (null, "defaultScope", "共享范围仅支持「部门共享」或「仅本机自用」。");
        if (!isAdmin)
        {
            if (!string.IsNullOrWhiteSpace(OwnerName) &&
                !OwnerName.Trim().Equals(current.OwnerName, StringComparison.OrdinalIgnoreCase))
                return (null, "ownerName", "普通成员姓名由院内登录账号决定，不可自行修改。");
        }
        if (!isSuperAdmin)
        {
            if (RegistryUrl is not null || BackupRegistryUrlsText is not null || BackupRegistryUrls is not null ||
                AllowIntranetHttpPairing.HasValue || EnableHubServer.HasValue || HubPort.HasValue ||
                HubRosterPublic.HasValue || HubPackageZipPath is not null ||
                HubCertPath is not null || HubCertPassword is not null ||
                Fence is not null || EnableLanDiscovery.HasValue || AcrobatToolDir is not null)
                return (null, "role", "仅超级管理员可修改内网围栏、登记中心与高级系统设置。");
        }
        if (HubPort is < 1 or > 65535)
            return (null, "hubPort", "登记中心端口须在 1 到 65535 之间。");

        // P2-9：目录类设置同样不接受 UNC / 设备路径。这些值最终会交给 Directory.Exists / Process.Start，
        // 一个 \server\share 就足以让设置页每次刷新都卡在出站 SMB 超时上。
        if (AcrobatToolDir is not null && IsUnsafePath(AcrobatToolDir))
            return (null, "acrobatToolDir", "不支持网络共享路径或设备路径，请选择本机目录。");
        if (HubCertPath is not null && IsUnsafePath(HubCertPath))
            return (null, "hubCertPath", "不支持网络共享路径或设备路径，请选择本机证书文件。");
        if (HubPackageZipPath is not null && IsUnsafePath(HubPackageZipPath))
            return (null, "hubPackageZipPath", "不支持网络共享路径或设备路径，请选择本机安装包。");

        var registryUrl = RegistryUrl?.Trim().TrimEnd('/');
        if (!string.IsNullOrEmpty(registryUrl) && !IsValidHttpUrl(registryUrl))
            return (null, "registryUrl", "请填写有效的 HTTP 或 HTTPS 登记中心地址。");

        List<string>? parsedBackups = null;
        if (BackupRegistryUrlsText is not null || BackupRegistryUrls is not null)
        {
            var rawItems = BackupRegistryUrls ??
                (BackupRegistryUrlsText ?? "")
                .Split(new[] { '\r', '\n', ',', '，', ';', '；' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();
            parsedBackups = [];
            foreach (var raw in rawItems)
            {
                var u = raw.Trim().TrimEnd('/');
                if (string.IsNullOrEmpty(u)) continue;
                if (!IsValidHttpUrl(u))
                    return (null, "backupRegistryUrlsText", $"备用登记中心地址无效：{u}");
                if (!parsedBackups.Contains(u, StringComparer.OrdinalIgnoreCase))
                    parsedBackups.Add(u);
            }
        }

        var next = current.CopyForSettings();
        if (Fence?.AllowedCidrsText is { } allowed)
        {
            var (cidrs, error) = NetworkUtils.ParseCidrInput(allowed);
            if (error is not null) return (null, "fence.allowedCidrsText", error);
            if (cidrs.Count == 0) return (null, "fence.allowedCidrsText", "请至少填写一个允许的内网网段。");
            next.Fence.AllowedIntranetCidrs = cidrs;
        }
        if (Fence?.DeniedCidrsText is { } denied)
        {
            var (cidrs, error) = NetworkUtils.ParseCidrInput(denied);
            if (error is not null) return (null, "fence.deniedCidrsText", error);
            next.Fence.DeniedCidrs = cidrs;
        }

        if (!string.IsNullOrWhiteSpace(OwnerName)) next.OwnerName = OwnerName.Trim();
        next.Department = Department?.Trim() ?? current.Department;
        next.Paused = Paused ?? current.Paused;
        next.DefaultScope = DefaultScope ?? current.DefaultScope;
        next.StrictStaticIpOnly = StrictStaticIpOnly ?? current.StrictStaticIpOnly;
        next.AllowIntranetHttpPairing = AllowIntranetHttpPairing ?? current.AllowIntranetHttpPairing;
        next.RegistryUrl = registryUrl ?? current.RegistryUrl;
        next.BackupRegistryUrls = parsedBackups ?? current.BackupRegistryUrls.ToList();
        next.EnableLanDiscovery = EnableLanDiscovery ?? current.EnableLanDiscovery;
        next.OcrScannedPdfs = OcrScannedPdfs ?? current.OcrScannedPdfs;
        next.IdleOnlyHeavyConversion = IdleOnlyHeavyConversion ?? current.IdleOnlyHeavyConversion;
        next.AcrobatToolDir = AcrobatToolDir?.Trim() ?? current.AcrobatToolDir;
        // v1.3.2 #4：分类型转换上限（普通成员可改；范围裁剪）
        next.MaxPdfTextMb = MaxPdfTextMb is { } pdfText ? ConversionLimits.ClampMb(pdfText, ConversionLimits.PdfTextMbMin, ConversionLimits.PdfTextMbMax) : current.MaxPdfTextMb;
        next.MaxPdfOcrMb = MaxPdfOcrMb is { } pdfOcr ? ConversionLimits.ClampMb(pdfOcr, ConversionLimits.PdfOcrMbMin, ConversionLimits.PdfOcrMbMax) : current.MaxPdfOcrMb;
        next.MaxOfficeDocMb = MaxOfficeDocMb is { } office ? ConversionLimits.ClampMb(office, ConversionLimits.OfficeMbMin, ConversionLimits.OfficeMbMax) : current.MaxOfficeDocMb;
        next.MaxLegacyOfficeMb = MaxLegacyOfficeMb is { } legacyMb ? ConversionLimits.ClampMb(legacyMb, ConversionLimits.LegacyMbMin, ConversionLimits.LegacyMbMax) : current.MaxLegacyOfficeMb;
        next.MaxPlainTextMb = MaxPlainTextMb is { } plain ? ConversionLimits.ClampMb(plain, ConversionLimits.PlainMbMin, ConversionLimits.PlainMbMax) : current.MaxPlainTextMb;
        next.MaxFlatOpcMillionChars = MaxFlatOpcMillionChars is { } flatOpc ? ConversionLimits.ClampMb(flatOpc, ConversionLimits.FlatOpcMillionMin, ConversionLimits.FlatOpcMillionMax) : current.MaxFlatOpcMillionChars;
        next.Fence.EnforceIntranetOnly = !isSuperAdmin ? true : (Fence?.EnforceIntranetOnly ?? current.Fence.EnforceIntranetOnly);
        next.Fence.RequireAnchorProbe = (!isSuperAdmin && !string.IsNullOrWhiteSpace(next.RegistryUrl))
            ? true
            : (Fence?.RequireAnchorProbe ?? current.Fence.RequireAnchorProbe);
        next.EnableHubServer = EnableHubServer ?? current.EnableHubServer;
        next.HubPort = HubPort ?? current.HubPort;
        next.HubRosterPublic = HubRosterPublic ?? current.HubRosterPublic;
        next.HubPackageZipPath = HubPackageZipPath?.Trim() ?? current.HubPackageZipPath;
        next.HubCertPath = HubCertPath?.Trim() ?? current.HubCertPath;
        next.HubCertPassword = HubCertPassword ?? current.HubCertPassword;
        return (next, null, null);
    }

    /// <summary>P2-9：UNC / 设备路径判定（与 LibraryServerBuilder.IsUnsafeLocalPath 同一口径）。</summary>
    internal static bool IsUnsafePath(string? path)
    {
        var p = (path ?? "").Trim();
        if (p.Length < 2) return false;
        if (p[0] == (char)92 && p[1] == (char)92) return true;
        if (p[0] == '/' && p[1] == '/') return true;
        return false;
    }

    private static bool IsValidHttpUrl(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
        uri.Scheme is "http" or "https" &&
        uri.Host.Length > 0 &&
        uri.UserInfo.Length == 0 &&
        uri.Query.Length == 0 &&
        uri.Fragment.Length == 0;
}

internal sealed class FenceSettingsPatch
{
    public bool? EnforceIntranetOnly { get; init; }
    public bool? RequireAnchorProbe { get; init; }
    public string? AllowedCidrsText { get; init; }
    public string? DeniedCidrsText { get; init; }
}

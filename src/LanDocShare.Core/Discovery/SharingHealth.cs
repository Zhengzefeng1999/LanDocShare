using System.Text.Json;

namespace LanDocShare.Core.Discovery;

/// <summary>
/// v1.3.9：单个共享节点的反向可达性诊断明细（中心反向探测产出）。
/// </summary>
public sealed record SharingHealthNodeInfo(
    string Key,
    string DeviceId,
    string OwnerName,
    string LibName,
    string Reachability,
    int ConsecutiveFailures,
    string LastProbeError,
    string LastProbeAt,
    int LastProbeLatencyMs = 0,
    bool IsCurrentDevice = false);

/// <summary>
/// v1.3.9：中心对调用方「双向共享健康度」的权威判定。
/// 无资料库 / 全仅本机自用 / 已暂停共享一律为 ok（绝不设贡献门槛）；
/// 仅当「声明对外共享，但他人持续连不进本人资料库」时进入 degraded / blocked，提醒本人修复或关闭共享。
/// </summary>
public sealed record SharingHealthSnapshot(
    string Status,
    bool CrossLibraryPaused,
    string ReasonCode,
    string Message,
    IReadOnlyList<SharingHealthNodeInfo> AffectedNodes,
    string CheckedAt = "")
{
    public static readonly SharingHealthSnapshot Ok = new("ok", false, "", "", []);

    public static SharingHealthSnapshot? TryParse(JsonElement root, string propertyName = "sharing_health")
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        if (!root.TryGetProperty(propertyName, out var el) || el.ValueKind != JsonValueKind.Object)
        {
            if (!root.TryGetProperty("sharingHealth", out el) || el.ValueKind != JsonValueKind.Object)
                return null;
        }
        return ParseObject(el);
    }

    public static SharingHealthSnapshot? ParseObject(JsonElement el)
    {
        if (el.ValueKind != JsonValueKind.Object) return null;
        string ReadStr(JsonElement obj, params string[] names)
        {
            foreach (var n in names)
            {
                if (obj.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String)
                    return (v.GetString() ?? "").Trim();
            }
            return "";
        }
        bool ReadBool(JsonElement obj, params string[] names)
        {
            foreach (var n in names)
            {
                if (obj.TryGetProperty(n, out var v))
                {
                    if (v.ValueKind == JsonValueKind.True) return true;
                    if (v.ValueKind == JsonValueKind.False) return false;
                }
            }
            return false;
        }
        int ReadInt(JsonElement obj, params string[] names)
        {
            foreach (var n in names)
            {
                if (obj.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var iv))
                    return iv;
            }
            return 0;
        }

        var status = ReadStr(el, "status");
        if (string.IsNullOrEmpty(status)) status = "ok";
        var paused = ReadBool(el, "crossLibraryPaused", "cross_library_paused");
        var reasonCode = ReadStr(el, "reasonCode", "reason_code");
        var message = ReadStr(el, "message");
        var checkedAt = ReadStr(el, "checkedAt", "checked_at");

        var nodes = new List<SharingHealthNodeInfo>();
        JsonElement arr;
        if ((el.TryGetProperty("affectedNodes", out arr) || el.TryGetProperty("affected_nodes", out arr)) &&
            arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in arr.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                nodes.Add(new SharingHealthNodeInfo(
                    Key: ReadStr(item, "key"),
                    DeviceId: ReadStr(item, "deviceId", "device_id"),
                    OwnerName: ReadStr(item, "ownerName", "owner_name"),
                    LibName: ReadStr(item, "libName", "lib_name"),
                    Reachability: ReadStr(item, "reachability"),
                    ConsecutiveFailures: ReadInt(item, "consecutiveFailures", "consecutive_failures"),
                    LastProbeError: ReadStr(item, "lastProbeError", "last_probe_error"),
                    LastProbeAt: ReadStr(item, "lastProbeAt", "last_probe_at"),
                    LastProbeLatencyMs: ReadInt(item, "lastProbeLatencyMs", "last_probe_latency_ms"),
                    IsCurrentDevice: ReadBool(item, "isCurrentDevice", "is_current_device")));
            }
        }

        return new SharingHealthSnapshot(status, paused, reasonCode, message, nodes, checkedAt);
    }
}

/// <summary>
/// v1.3.9：中心对单个共享节点执行一次反向探活的结果。
/// </summary>
public enum ReverseProbeKind
{
    Ok,
    NetworkError,
    AuthIssue,
    TlsIssue,
    ServiceError
}

public sealed record ReverseProbeOutcome(
    ReverseProbeKind Kind,
    string ErrorCode,
    int LatencyMs = 0);

using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace LanDocUpdate
{
    /// <summary>
    /// 给更新脚本用的证书放行委托。必须是编译好的 .NET 委托：
    /// PowerShell 脚本块 { $true } 会被 .NET 在工作线程上回调，那个线程没有运行空间，回调直接崩
    /// （实测 0/20 成功；委托 20/20）。
    /// </summary>
    public static class Cert
    {
        public static readonly RemoteCertificateValidationCallback Accept = new RemoteCertificateValidationCallback(AcceptAny);

        public static bool AcceptAny(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
        {
            return true;
        }
    }
}

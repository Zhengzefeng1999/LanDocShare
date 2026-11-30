using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace LanDocFix
{
    public static class Cert
    {
        public static readonly RemoteCertificateValidationCallback Accept = new RemoteCertificateValidationCallback(AcceptAny);

        public static bool AcceptAny(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
        {
            return true;
        }
    }
}

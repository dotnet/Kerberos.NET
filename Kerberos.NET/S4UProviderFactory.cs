// -----------------------------------------------------------------------
// Licensed to The .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// -----------------------------------------------------------------------

using System;
using Kerberos.NET.Client;
using Kerberos.NET.Configuration;
using Kerberos.NET.Credentials;
using Kerberos.NET.Crypto;
using Microsoft.Extensions.Logging;

namespace Kerberos.NET
{
    internal class S4UProviderFactory : IS4UProviderFactory
    {
        private readonly Lazy<KerberosClient> client;
        private readonly KerberosCredential credential;

        public S4UProviderFactory(string upn, KeyTable keytab, KerberosClient delegationClient, Krb5Config config = null, ILoggerFactory logger = null)
        {
            // this can create a ticket cache, which polls in the background and is never disposed of here
            // so don't do it for an authenticator that might never delegate anything

            this.client = new Lazy<KerberosClient>(() => KerberosClient.CopyOrCreate(delegationClient, config, logger));
            this.credential = new KeytabCredential(upn, keytab);
        }

        public IS4UProvider CreateProvider(DecryptedKrbApReq krbApReq) => new S4UProvider(this.client.Value, this.credential, krbApReq);
    }
}

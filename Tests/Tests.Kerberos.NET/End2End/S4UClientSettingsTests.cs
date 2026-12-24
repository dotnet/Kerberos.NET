// -----------------------------------------------------------------------
// Licensed to The .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// -----------------------------------------------------------------------

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Kerberos.NET;
using Kerberos.NET.Client;
using Kerberos.NET.Configuration;
using Kerberos.NET.Credentials;
using Kerberos.NET.Crypto;
using Kerberos.NET.Entities;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using static Tests.Kerberos.NET.KdcListener;

namespace Tests.Kerberos.NET
{
    [TestClass]
    public class S4UClientSettingsTests : KdcListenerTestBase
    {
        [TestMethod]
        public async Task DelegatedRequestKeepsTransportSettings()
        {
            using (var listener = StartListener(0))
            {
                var transport = new RecordingTransport(listener);

                using (var client = new KerberosClient(transports: transport)
                {
                    MaximumRetries = 3,
                    ConnectTimeout = TimeSpan.FromSeconds(4),
                    SendTimeout = TimeSpan.FromSeconds(5),
                    ReceiveTimeout = TimeSpan.FromSeconds(6)
                })
                {
                    await RequestDelegatedTicket(listener, CreateAuthenticator(client));

                    // both clients send through the same transport, so whatever a delegated request leaves
                    // on it is also what any request the original client is in the middle of will use

                    Assert.AreEqual(client.MaximumRetries, transport.MaximumAttempts);
                    Assert.AreEqual(client.ConnectTimeout, transport.ConnectTimeout);
                    Assert.AreEqual(client.SendTimeout, transport.SendTimeout);
                    Assert.AreEqual(client.ReceiveTimeout, transport.ReceiveTimeout);
                }
            }
        }

        [TestMethod]
        public async Task ServiceAccountAsReqUsesAuthenticationOptions()
        {
            using (var listener = StartListener(0))
            {
                var transport = new RecordingTransport(listener);

                using (var client = new KerberosClient(transports: transport))
                {
                    client.AuthenticationOptions &= ~AuthenticationOptions.Renewable;

                    await RequestDelegatedTicket(listener, CreateAuthenticator(client));

                    Assert.AreEqual(client.KdcOptions, transport.AsReqs[0].Body.KdcOptions);
                }
            }
        }

        [TestMethod]
        public async Task DelegatedRequestWaitsForPreAuthenticationHints()
        {
            using (var listener = StartListener(0))
            {
                var transport = new RecordingTransport(listener);

                using (var client = new KerberosClient(transports: transport))
                {
                    await client.Authenticate(new KerberosPasswordCredential(AdminAtCorpUserName, FakeAdminAtCorpPassword));

                    Assert.IsTrue(client.AuthenticationOptions.HasFlag(AuthenticationOptions.PreAuthenticate));

                    transport.AsReqs.Clear();

                    await RequestDelegatedTicket(listener, CreateAuthenticator(client));

                    // the KDC has only said which key to use for the original client's credential

                    Assert.AreEqual(2, transport.AsReqs.Count);
                    Assert.IsFalse(transport.AsReqs[0].PaData.Any(p => p.Type == PaDataType.PA_ENC_TIMESTAMP));
                    Assert.IsTrue(transport.AsReqs[1].PaData.Any(p => p.Type == PaDataType.PA_ENC_TIMESTAMP));
                }
            }
        }

        [TestMethod]
        public async Task DelegatedRequestDoesNotCreateCacheFile()
        {
            using (var listener = StartListener(0))
            using (var cacheFile = new TemporaryFile(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName())))
            {
                var config = Krb5Config.Default();

                config.Defaults.DefaultCCacheName = cacheFile.File;

                using (var client = new KerberosClient(config, transports: new InMemoryTransport(listener)) { CacheInMemory = false })
                {
                    await RequestDelegatedTicket(listener, CreateAuthenticator(client));

                    Assert.IsFalse(File.Exists(cacheFile.File));
                }
            }
        }

        private static KerberosAuthenticator CreateAuthenticator(KerberosClient delegationClient)
        {
            var service = new PrincipalName(
                PrincipalNameType.NT_PRINCIPAL,
                "CORP.IDENTITYINTERVENTION.COM",
                new[] { FakeAppServiceSpn }
            );

            var keytab = new KeyTable(
                new KerberosKey(
                    FakeAdminAtCorpPassword,
                    service,
                    etype: EncryptionType.AES256_CTS_HMAC_SHA1_96,
                    saltType: SaltType.ActiveDirectoryUser
                )
            );

            return new KerberosAuthenticator(FakeAppServiceSpn, keytab, delegationClient);
        }

        private static async Task RequestDelegatedTicket(KdcListener listener, KerberosAuthenticator authenticator)
        {
            using (var user = CreateClient(listener))
            {
                await user.Authenticate(new KerberosPasswordCredential(TestAtCorpUserName, FakeAdminAtCorpPassword));

                var ticket = await user.GetServiceTicket(FakeAppServiceSpn);

                var identity = (KerberosIdentity)await authenticator.Authenticate(ticket.EncodeApplication());

                var delegated = await identity.GetDelegatedServiceTicket("host/backend.corp.identityintervention.com");

                Assert.IsNotNull(delegated);
            }
        }

        private class RecordingTransport : InMemoryTransport
        {
            public RecordingTransport(KdcListener listener)
                : base(listener)
            {
            }

            public List<KrbAsReq> AsReqs { get; } = new List<KrbAsReq>();

            public override Task<ReadOnlyMemory<byte>> SendMessage(
                string domain,
                ReadOnlyMemory<byte> req,
                CancellationToken cancellation = default
            )
            {
                if (KrbMessage.DetectMessageType(req) == MessageType.KRB_AS_REQ)
                {
                    this.AsReqs.Add(KrbAsReq.DecodeApplication(req));
                }

                return base.SendMessage(domain, req, cancellation);
            }
        }
    }
}

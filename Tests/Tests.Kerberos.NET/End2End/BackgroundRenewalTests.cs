// -----------------------------------------------------------------------
// Licensed to The .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// -----------------------------------------------------------------------

using System;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Kerberos.NET;
using Kerberos.NET.Client;
using Kerberos.NET.Credentials;
using Kerberos.NET.Entities;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using static Tests.Kerberos.NET.KdcListener;

namespace Tests.Kerberos.NET
{
    [TestClass]
    public class BackgroundRenewalTests : KdcListenerTestBase
    {
        private const string TgtName = "krbtgt/corp.identityintervention.com";

        [TestMethod]
        public async Task ExpiringTgtIsRenewed()
        {
            using (var listener = StartListener(0))
            {
                var transport = new CountingTransport(listener);

                using (var client = await CreateAuthenticatedClient(transport))
                {
                    AgeTgts(client, TimeSpan.FromMinutes(5), TimeSpan.FromDays(1));

                    var before = client.Cache.GetCacheItem<KerberosClientCacheEntry>(TgtName);

                    transport.Requests = 0;

                    await PollCache(client);

                    var after = client.Cache.GetCacheItem<KerberosClientCacheEntry>(TgtName);

                    Assert.AreEqual(1, transport.Requests);
                    Assert.IsTrue(after.EndTime > before.EndTime + TimeSpan.FromHours(1));

                    // the renewed ticket is nowhere near expiring so it's left alone

                    await PollCache(client);

                    Assert.AreEqual(1, transport.Requests);
                }
            }
        }

        [TestMethod]
        [DataRow(600, 1440, DisplayName = "Not close to expiring")]
        [DataRow(5, null, DisplayName = "Not renewable")]
        [DataRow(5, 5, DisplayName = "Already valid for the whole renewal window")]
        [DataRow(-3, 1440, DisplayName = "Expired within the clock skew")]
        [DataRow(-10, 1440, DisplayName = "Expired beyond the clock skew")]
        public async Task TgtIsNotRenewed(int endsInMinutes, int? renewableForMinutes)
        {
            using (var listener = StartListener(0))
            {
                var transport = new CountingTransport(listener);

                using (var client = await CreateAuthenticatedClient(transport))
                {
                    AgeTgts(
                        client,
                        TimeSpan.FromMinutes(endsInMinutes),
                        renewableForMinutes == null ? null : TimeSpan.FromMinutes(renewableForMinutes.Value)
                    );

                    transport.Requests = 0;

                    await PollCache(client);

                    Assert.AreEqual(0, transport.Requests);
                }
            }
        }

        [TestMethod]
        public async Task FailedRenewalDoesNotBlockOtherTickets()
        {
            using (var listener = StartListener(0))
            {
                var transport = new CountingTransport(listener);

                using (var client = await CreateAuthenticatedClient(transport))
                {
                    // chasing the referral leaves a second TGT in the cache

                    await client.GetServiceTicket(FakeAppServiceInOtherRealm);

                    Assert.AreEqual(2, AgeTgts(client, TimeSpan.FromMinutes(5), TimeSpan.FromDays(1)));

                    transport.Requests = 0;
                    transport.Fail = true;

                    await PollCache(client);

                    Assert.AreEqual(2, transport.Requests);
                }
            }
        }

        private static async Task<KerberosClient> CreateAuthenticatedClient(CountingTransport transport)
        {
            var client = new KerberosClient(transports: transport) { CacheInMemory = true };

            await client.Authenticate(new KerberosPasswordCredential(AdminAtCorpUserName, FakeAdminAtCorpPassword));

            // stop the cache's own background loop so the only polls are the ones made by the test

            var loop = typeof(TicketCacheBase).GetField("backgroundRunner", BindingFlags.NonPublic | BindingFlags.Instance);

            ((IDisposable)client.Cache).Dispose();

            await Task.WhenAny((Task)loop.GetValue(client.Cache));

            client.RenewTickets = true;

            return client;
        }

        private static int AgeTgts(KerberosClient client, TimeSpan endsIn, TimeSpan? renewableFor)
        {
            var now = DateTimeOffset.UtcNow;

            var tgts = ((ITicketCache2)client.Cache).GetAll()
                                                    .Cast<KerberosClientCacheEntry>()
                                                    .Where(t => t.SName.IsKrbtgt())
                                                    .ToList();

            foreach (var tgt in tgts)
            {
                var aged = tgt;

                aged.EndTime = now + endsIn;
                aged.RenewTill = now + renewableFor;

                client.Cache.Add(new TicketCacheEntry
                {
                    Key = aged.SName.FullyQualifiedName,
                    Expires = aged.EndTime,
                    RenewUntil = aged.RenewTill,
                    Value = aged
                });
            }

            return tgts.Count;
        }

        private static Task PollCache(KerberosClient client)
        {
            // run the poll directly instead of waiting on the refresh interval

            var poll = typeof(TicketCacheBase).GetMethod("BackgroundCacheOperation", BindingFlags.NonPublic | BindingFlags.Instance);

            return (Task)poll.Invoke(client.Cache, null);
        }

        private class CountingTransport : InMemoryTransport
        {
            public CountingTransport(KdcListener listener)
                : base(listener)
            {
            }

            public int Requests { get; set; }

            public bool Fail { get; set; }

            public override Task<ReadOnlyMemory<byte>> SendMessage(
                string domain,
                ReadOnlyMemory<byte> req,
                CancellationToken cancellation = default
            )
            {
                this.Requests++;

                if (this.Fail)
                {
                    throw new InvalidOperationException("The KDC is unavailable");
                }

                return base.SendMessage(domain, req, cancellation);
            }
        }
    }
}

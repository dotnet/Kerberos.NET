// -----------------------------------------------------------------------
// Licensed to The .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// -----------------------------------------------------------------------

using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Kerberos.NET.Configuration;
using Kerberos.NET.Entities;
using Kerberos.NET.Server;
using Kerberos.NET.Transport;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Tests.Kerberos.NET
{
    [TestClass]
    public class TcpClosedConnectionTests : KdcListenerTestBase
    {
        private const string Realm = "corp.identityintervention.com";

        private static readonly byte[] Request = new byte[] { 1, 2, 3, 4 };

        [TestMethod]
        public async Task KdcClosesConnectionAfterKrbError()
        {
            using (var kdc = KdcListener.StartListener(0))
            using (var server = new FakeTcpKdc(async (connection, request, stream) =>
            {
                var response = await kdc.Receive(request);

                await WriteResponse(stream, response);

                return !KrbError.CanDecode(response);
            }))
            {
                await RequestAndValidateTickets(null, AdminAtCorpUserName, FakeAdminAtCorpPassword, server.Address);

                Assert.IsTrue(server.Connections > 1);
            }
        }

        [TestMethod]
        public async Task PooledConnectionClosedAfterRequestIsSent()
        {
            // the first connection isn't closed until it receives a second request
            // so there's no way to know the socket is dead when it leaves the pool

            int requestsOnFirst = 0;

            // other tests shorten the window, which would let the idle socket be scavenged between the requests

            var scavengeWindow = TcpKerberosTransport.ScavengeWindow;
            TcpKerberosTransport.ScavengeWindow = TimeSpan.FromSeconds(30);

            try
            {
                using (var server = new FakeTcpKdc(async (connection, request, stream) =>
                {
                    if (connection == 1 && ++requestsOnFirst > 1)
                    {
                        return false;
                    }

                    await WriteResponse(stream, request);

                    return true;
                }))
                using (var transport = CreateTransport(server))
                {
                    await transport.SendMessage(Realm, Request);

                    var response = await transport.SendMessage(Realm, Request);

                    CollectionAssert.AreEqual(Request, response.ToArray());
                    Assert.AreEqual(2, requestsOnFirst);
                    Assert.AreEqual(2, server.Connections);
                }
            }
            finally
            {
                TcpKerberosTransport.ScavengeWindow = scavengeWindow;
            }
        }

        [TestMethod]
        public async Task NewConnectionClosedWithoutResponse()
        {
            using (var server = new FakeTcpKdc((connection, request, stream) => Task.FromResult(false)))
            using (var transport = CreateTransport(server))
            {
                await Assert.ThrowsExceptionAsync<KerberosTransportException>(() => transport.SendMessage(Realm, Request));

                Assert.AreEqual(1, server.Connections);
            }
        }

        [TestMethod]
        public async Task ConnectionWithUnreadResponseIsNotReused()
        {
            using (var server = new FakeTcpKdc(async (connection, request, stream) =>
            {
                await WriteResponse(stream, request);

                return true;
            }))
            using (var transport = CreateTransport(server))
            {
                // gives up after the request is sent but before anything is read

                transport.ReceiveTimeout = TimeSpan.Zero;

                try
                {
                    await transport.SendMessage(Realm, Request);

                    Assert.Fail("Expected the first request to time out");
                }
                catch (OperationCanceledException)
                {
                }

                transport.ReceiveTimeout = TimeSpan.FromSeconds(10);

                var secondRequest = new byte[] { 5, 6, 7, 8 };
                var response = await transport.SendMessage(Realm, secondRequest);

                CollectionAssert.AreEqual(secondRequest, response.ToArray());
                Assert.AreEqual(2, server.Connections);
            }
        }

        [TestMethod]
        public async Task KdcStopsReadingWhenClientDisconnects()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);

            listener.Start();

            try
            {
                using (var client = new TcpClient())
                {
                    await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);

                    using (var worker = new NoopSocketWorker(await listener.AcceptSocketAsync()))
                    {
                        var handling = worker.HandleSocket();

                        client.Client.Shutdown(SocketShutdown.Send);

                        await handling.WaitAsync(TimeSpan.FromSeconds(5));
                    }
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        private static TcpKerberosTransport CreateTransport(FakeTcpKdc server)
        {
            var transport = new TcpKerberosTransport(null) { Configuration = Krb5Config.Default() };

            transport.Configuration.Defaults.DnsLookupKdc = false;
            transport.Configuration.Defaults.PrioritizeKdcByPing = false;
            transport.ClientRealmService.PinKdc(Realm, server.Address);

            return transport;
        }

        private static async Task WriteResponse(Stream stream, ReadOnlyMemory<byte> response)
        {
            var message = new byte[response.Length + 4];

            BinaryPrimitives.WriteInt32BigEndian(message, response.Length);
            response.CopyTo(message.AsMemory(4));

            await stream.WriteAsync(message);
        }

        private class NoopSocketWorker : SocketWorkerBase
        {
            public NoopSocketWorker(Socket socket)
                : base(socket, new KdcServerOptions { Cancellation = new CancellationTokenSource() })
            {
            }

            protected override Task<ReadOnlyMemory<byte>> ProcessRequest(ReadOnlyMemory<byte> request, CancellationToken cancellation)
            {
                return Task.FromResult(request);
            }
        }

        /// <summary>
        /// Hands each request to a callback, along with the number of the connection it arrived on,
        /// and closes the connection once the callback returns false.
        /// </summary>
        private class FakeTcpKdc : IDisposable
        {
            private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            private readonly Func<int, byte[], Stream, Task<bool>> onRequest;

            private int connections;

            public FakeTcpKdc(Func<int, byte[], Stream, Task<bool>> onRequest)
            {
                this.onRequest = onRequest;
                this.listener.Start();

                _ = this.Accept();
            }

            public int Connections => Volatile.Read(ref this.connections);

            public string Address => this.listener.LocalEndpoint.ToString();

            public void Dispose() => this.listener.Stop();

            private async Task Accept()
            {
                while (true)
                {
                    var client = await this.listener.AcceptTcpClientAsync();

                    _ = this.Handle(client, Interlocked.Increment(ref this.connections));
                }
            }

            private async Task Handle(TcpClient client, int connection)
            {
                using (client)
                {
                    var stream = client.GetStream();
                    byte[] request;

                    do
                    {
                        var length = new byte[4];
                        await stream.ReadExactlyAsync(length);

                        request = new byte[BinaryPrimitives.ReadInt32BigEndian(length)];
                        await stream.ReadExactlyAsync(request);
                    }
                    while (await this.onRequest(connection, request, stream));
                }
            }
        }
    }
}

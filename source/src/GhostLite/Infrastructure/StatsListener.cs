using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using GhostLite.Models;

namespace GhostLite.Infrastructure
{
    internal sealed class StatsListener : IDisposable
    {
        private readonly object sync = new object();
        private readonly Dictionary<int, LiveProcessStats> current = new Dictionary<int, LiveProcessStats>();
        private readonly LogSink log;
        private UdpClient client;
        private Thread thread;
        private volatile bool stopping;
        private DateTime lastRejectedLogUtc = DateTime.MinValue;

        public int Port { get; private set; }

        public StatsListener(LogSink log)
        {
            this.log = log;
        }

        public void Start(int port)
        {
            if (client != null)
                return;
            stopping = false;
            client = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
            client.Client.ReceiveTimeout = 1000;
            Port = ((IPEndPoint)client.Client.LocalEndPoint).Port;
            thread = new Thread(ReceiveLoop);
            thread.IsBackground = true;
            thread.Name = "GhostLite Stats";
            thread.Start();
            log.Append("Stats listener started on 127.0.0.1:" + Port + ".");
        }

        public LiveProcessStats[] SnapshotActive(DateTime nowUtc, TimeSpan activeWindow)
        {
            lock (sync)
            {
                DateTime removeBefore = nowUtc.Subtract(TimeSpan.FromSeconds(40));
                int[] stale = current.Where(delegate(KeyValuePair<int, LiveProcessStats> pair)
                {
                    return pair.Value.LastUpdateUtc < removeBefore;
                }).Select(delegate(KeyValuePair<int, LiveProcessStats> pair) { return pair.Key; }).ToArray();
                for (int i = 0; i < stale.Length; i++)
                    current.Remove(stale[i]);

                DateTime activeAfter = nowUtc.Subtract(activeWindow);
                return current.Values.Where(delegate(LiveProcessStats item)
                {
                    return item.LastUpdateUtc >= activeAfter;
                }).ToArray();
            }
        }

        private void ReceiveLoop()
        {
            while (!stopping)
            {
                try
                {
                    IPEndPoint sender = null;
                    byte[] bytes = client.Receive(ref sender);
                    if (bytes.Length > 4096)
                    {
                        LogRejected("Oversized stats datagram rejected.");
                        continue;
                    }
                    LiveProcessStats stats;
                    if (StatsParser.TryParse(Encoding.UTF8.GetString(bytes), DateTime.UtcNow, out stats))
                    {
                        lock (sync)
                            current[stats.Pid] = stats;
                    }
                }
                catch (SocketException ex)
                {
                    if (!stopping && ex.SocketErrorCode != SocketError.TimedOut)
                        log.Append("Stats listener error: " + ex.Message);
                }
                catch (ObjectDisposedException)
                {
                    if (!stopping)
                        log.Append("Stats listener closed unexpectedly.");
                }
                catch (Exception ex)
                {
                    if (!stopping)
                        log.Append("Stats message rejected: " + ex.Message);
                }
            }
        }

        private void LogRejected(string message)
        {
            DateTime now = DateTime.UtcNow;
            if (now - lastRejectedLogUtc < TimeSpan.FromSeconds(10))
                return;
            lastRejectedLogUtc = now;
            log.Append(message);
        }

        public void Dispose()
        {
            stopping = true;
            UdpClient existing = client;
            client = null;
            if (existing != null)
                existing.Close();
            if (thread != null && thread.IsAlive)
                thread.Join(1500);
            thread = null;
            lock (sync)
                current.Clear();
        }
    }
}

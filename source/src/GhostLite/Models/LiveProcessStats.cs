using System;

namespace GhostLite.Models
{
    internal sealed class LiveProcessStats
    {
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public ulong Up { get; set; }
        public ulong Down { get; set; }
        public int Latency { get; set; }
        public int Connections { get; set; }
        public string Node { get; set; }
        public string Dns { get; set; }
        public DateTime LastUpdateUtc { get; set; }

        public LiveProcessStats()
        {
            Node = string.Empty;
            Dns = string.Empty;
            Latency = -1;
        }
    }
}

namespace GhostLite.Models
{
    internal sealed class TcpConnectionEntry
    {
        public int Pid { get; set; }
        public string LocalAddress { get; set; }
        public int LocalPort { get; set; }
        public string RemoteAddress { get; set; }
        public int RemotePort { get; set; }
        public string State { get; set; }

        public TcpConnectionEntry()
        {
            LocalAddress = string.Empty;
            RemoteAddress = string.Empty;
            State = string.Empty;
        }

        public string FormatRemoteEndpoint()
        {
            return RemoteAddress + ":" + RemotePort;
        }
    }
}

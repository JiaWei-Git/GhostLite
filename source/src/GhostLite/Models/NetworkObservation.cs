using System.Collections.Generic;
using System.Linq;

namespace GhostLite.Models
{
    internal sealed class NetworkObservation
    {
        public int ActiveProcessCount { get; private set; }
        public bool Available { get; private set; }
        public string ErrorMessage { get; private set; }
        public TcpConnectionEntry[] ProxyConnections { get; private set; }
        public TcpConnectionEntry[] DirectExternalConnections { get; private set; }

        public int ProxyConnectionCount
        {
            get { return ProxyConnections.Length; }
        }

        public int DirectExternalConnectionCount
        {
            get { return DirectExternalConnections.Length; }
        }

        public bool HasDirectExternalRisk
        {
            get { return DirectExternalConnections.Length > 0; }
        }

        public static NetworkObservation Empty
        {
            get { return Create(0, null, null); }
        }

        public static NetworkObservation Create(
            int activeProcessCount,
            IEnumerable<TcpConnectionEntry> proxyConnections,
            IEnumerable<TcpConnectionEntry> directExternalConnections)
        {
            NetworkObservation observation = new NetworkObservation();
            observation.ActiveProcessCount = activeProcessCount;
            observation.Available = true;
            observation.ErrorMessage = string.Empty;
            observation.ProxyConnections = (proxyConnections ?? new TcpConnectionEntry[0]).ToArray();
            observation.DirectExternalConnections = (directExternalConnections ?? new TcpConnectionEntry[0]).ToArray();
            return observation;
        }

        public static NetworkObservation Unavailable(int activeProcessCount, string errorMessage)
        {
            NetworkObservation observation = Create(activeProcessCount, null, null);
            observation.Available = false;
            observation.ErrorMessage = errorMessage ?? string.Empty;
            return observation;
        }

        private NetworkObservation()
        {
        }
    }
}

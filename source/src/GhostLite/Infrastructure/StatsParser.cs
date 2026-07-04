using System;
using System.Collections.Generic;
using GhostLite.Models;

namespace GhostLite.Infrastructure
{
    internal static class StatsParser
    {
        public static bool TryParse(string message, DateTime receivedUtc, out LiveProcessStats stats)
        {
            stats = null;
            if (string.IsNullOrWhiteSpace(message) ||
                !message.StartsWith("[stats]", StringComparison.Ordinal))
                return false;

            Dictionary<string, string> values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string[] parts = message.Substring(7).Trim().Split('|');
            for (int i = 0; i < parts.Length; i++)
            {
                int separator = parts[i].IndexOf(':');
                if (separator > 0)
                    values[parts[i].Substring(0, separator)] = parts[i].Substring(separator + 1);
            }

            int pid;
            string pidText;
            if (!values.TryGetValue("pid", out pidText) || !int.TryParse(pidText, out pid) || pid <= 0)
                return false;

            LiveProcessStats parsed = new LiveProcessStats();
            parsed.Pid = pid;
            int parentPid;
            ulong up;
            ulong down;
            int latency;
            int connections;
            ParseInt(values, "ppid", out parentPid);
            ParseUlong(values, "up", out up);
            ParseUlong(values, "down", out down);
            ParseInt(values, "lat", out latency);
            ParseInt(values, "conns", out connections);
            parsed.ParentPid = parentPid;
            parsed.Up = up;
            parsed.Down = down;
            parsed.Latency = latency;
            parsed.Connections = connections;
            parsed.Node = Get(values, "node");
            parsed.Dns = Get(values, "dns");
            parsed.LastUpdateUtc = receivedUtc;
            stats = parsed;
            return true;
        }

        private static string Get(Dictionary<string, string> values, string key)
        {
            string value;
            return values.TryGetValue(key, out value) ? value : string.Empty;
        }

        private static void ParseInt(Dictionary<string, string> values, string key, out int value)
        {
            int.TryParse(Get(values, key), out value);
        }

        private static void ParseUlong(Dictionary<string, string> values, string key, out ulong value)
        {
            ulong.TryParse(Get(values, key), out value);
        }
    }
}

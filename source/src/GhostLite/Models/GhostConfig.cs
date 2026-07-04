using System;
using System.Runtime.Serialization;

namespace GhostLite.Models
{
    [DataContract]
    internal sealed class GhostConfig
    {
        [DataMember(Name = "dns", Order = 1)]
        public DnsConfig Dns { get; set; }

        [DataMember(Name = "upstream", Order = 2)]
        public UpstreamConfig[] Upstream { get; set; }

        [DataMember(Name = "traffic", Order = 3)]
        public TrafficConfig Traffic { get; set; }

        [DataMember(Name = "injection", Order = 4)]
        public InjectionConfig Injection { get; set; }

        public GhostConfig()
        {
            Dns = new DnsConfig();
            Upstream = new[] { new UpstreamConfig() };
            Traffic = new TrafficConfig();
            Injection = new InjectionConfig();
        }

        public void Normalize()
        {
            if (Dns == null)
                Dns = new DnsConfig();
            Dns.Normalize();
            if (Upstream == null || Upstream.Length == 0)
                Upstream = new[] { new UpstreamConfig() };
            for (int i = 0; i < Upstream.Length; i++)
            {
                if (Upstream[i] == null)
                    Upstream[i] = new UpstreamConfig();
                Upstream[i].Normalize();
            }
            if (Traffic == null)
                Traffic = new TrafficConfig();
            Traffic.Normalize();
            if (Injection == null)
                Injection = new InjectionConfig();
            Injection.Normalize();
        }

        public UpstreamConfig ActiveUpstream()
        {
            Normalize();
            for (int i = 0; i < Upstream.Length; i++)
            {
                if (Upstream[i].Active)
                    return Upstream[i];
            }
            Upstream[0].Active = true;
            return Upstream[0];
        }
    }

    [DataContract]
    internal sealed class DnsConfig
    {
        [DataMember(Name = "enabled", Order = 1)]
        public bool Enabled { get; set; }

        [DataMember(Name = "server", Order = 2)]
        public string Server { get; set; }

        [DataMember(Name = "port", Order = 3)]
        public int Port { get; set; }

        public DnsConfig()
        {
            Enabled = true;
            Server = "8.8.8.8";
            Port = 53;
        }

        public void Normalize()
        {
            if (string.IsNullOrWhiteSpace(Server))
                Server = "8.8.8.8";
            if (Port < 1 || Port > 65535)
                Port = 53;
        }
    }

    [DataContract]
    internal sealed class UpstreamConfig
    {
        [DataMember(Name = "id", Order = 1)]
        public string Id { get; set; }

        [DataMember(Name = "name", Order = 2)]
        public string Name { get; set; }

        [DataMember(Name = "type", Order = 3)]
        public string Type { get; set; }

        [DataMember(Name = "addr", Order = 4)]
        public string Address { get; set; }

        [DataMember(Name = "active", Order = 5)]
        public bool Active { get; set; }

        [DataMember(Name = "builtin", Order = 6)]
        public bool Builtin { get; set; }

        public UpstreamConfig()
        {
            Id = "active";
            Name = "Active Proxy";
            Type = "Mixed";
            Address = "127.0.0.1:7890";
            Active = true;
            Builtin = false;
        }

        public void Normalize()
        {
            if (string.IsNullOrWhiteSpace(Id))
                Id = "active";
            if (string.IsNullOrWhiteSpace(Name))
                Name = "Active Proxy";
            if (string.IsNullOrWhiteSpace(Type))
                Type = "Mixed";
            if (string.IsNullOrWhiteSpace(Address))
                Address = "127.0.0.1:7890";
        }
    }

    [DataContract]
    internal sealed class TrafficConfig
    {
        [DataMember(Name = "totalDownload", Order = 1)]
        public ulong TotalDownload { get; set; }

        [DataMember(Name = "totalUpload", Order = 2)]
        public ulong TotalUpload { get; set; }

        [DataMember(Name = "history", Order = 3)]
        public object[] History { get; set; }

        public TrafficConfig()
        {
            History = new object[0];
        }

        public void Normalize()
        {
            if (History == null)
                History = new object[0];
        }
    }

    [DataContract]
    internal sealed class InjectionConfig
    {
        [DataMember(Name = "history", Order = 1)]
        public object[] History { get; set; }

        public InjectionConfig()
        {
            History = new object[0];
        }

        public void Normalize()
        {
            if (History == null)
                History = new object[0];
        }
    }

    internal sealed class RuntimeSettings
    {
        public string ProxyHost { get; private set; }
        public int ProxyPort { get; private set; }
        public string DnsServer { get; private set; }
        public int DnsPort { get; private set; }
        public string NodeName { get; private set; }

        public RuntimeSettings(string proxyHost, int proxyPort, string dnsServer, int dnsPort, string nodeName)
        {
            ProxyHost = proxyHost;
            ProxyPort = proxyPort;
            DnsServer = dnsServer;
            DnsPort = dnsPort;
            NodeName = nodeName;
        }
    }
}

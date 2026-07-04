using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.Serialization.Json;
using System.Text;
using GhostLite.Models;

namespace GhostLite.Infrastructure
{
    internal sealed class SettingsStore
    {
        private const long MaxJsonBytes = 4L * 1024L * 1024L;
        private readonly RuntimeLayout layout;

        public SettingsStore(RuntimeLayout layout)
        {
            this.layout = layout;
        }

        public IList<TargetItem> LoadTargets()
        {
            List<TargetItem> result = new List<TargetItem>();
            if (!File.Exists(layout.TargetsPath))
                return result;

            string json = ReadBoundedText(layout.TargetsPath).Trim();
            if (json.Length == 0)
                return result;

            if (json.StartsWith("[", StringComparison.Ordinal))
            {
                TargetItem[] items = Deserialize<TargetItem[]>(json);
                if (items != null)
                    result.AddRange(items);
            }
            else
            {
                TargetItem item = Deserialize<TargetItem>(json);
                if (item != null)
                    result.Add(item);
            }

            for (int i = result.Count - 1; i >= 0; i--)
            {
                if (result[i] == null || string.IsNullOrWhiteSpace(result[i].Path))
                    result.RemoveAt(i);
                else
                    result[i].Normalize();
            }
            return result;
        }

        public GhostConfig LoadConfig()
        {
            GhostConfig config = File.Exists(layout.ConfigPath)
                ? Deserialize<GhostConfig>(ReadBoundedText(layout.ConfigPath))
                : new GhostConfig();
            if (config == null)
                config = new GhostConfig();
            config.Normalize();
            return config;
        }

        public UiSettings LoadUiSettings()
        {
            UiSettings settings = File.Exists(layout.UiSettingsPath)
                ? Deserialize<UiSettings>(ReadBoundedText(layout.UiSettingsPath))
                : new UiSettings();
            if (settings == null)
                settings = new UiSettings();
            settings.Normalize();
            return settings;
        }

        public void SaveTargets(IEnumerable<TargetItem> targets)
        {
            List<TargetItem> items = new List<TargetItem>(targets);
            WriteAtomic(layout.TargetsPath, items.ToArray());
        }

        public void SaveConfig(GhostConfig config)
        {
            config.Normalize();
            WriteAtomic(layout.ConfigPath, config);
        }

        public void SaveUiSettings(UiSettings settings)
        {
            if (settings == null)
                settings = new UiSettings();
            settings.Normalize();
            WriteAtomic(layout.UiSettingsPath, settings);
        }

        public static RuntimeSettings ValidateRuntimeSettings(string proxyAddress, string dnsAddress)
        {
            string host;
            int port;
            if (!TryParseEndpoint(proxyAddress, out host, out port))
                throw new InvalidOperationException("Proxy address must be host:port, for example 127.0.0.1:7890.");

            IPAddress dns;
            if (!IPAddress.TryParse((dnsAddress ?? string.Empty).Trim(), out dns))
                throw new InvalidOperationException("DNS server must be a valid IP address.");

            return new RuntimeSettings(host, port, dns.ToString(), 53, "Active Proxy");
        }

        public static bool TryParseEndpoint(string value, out string host, out int port)
        {
            host = string.Empty;
            port = 0;
            string input = (value ?? string.Empty).Trim();
            if (input.Length == 0)
                return false;

            string portText;
            int separator = input.LastIndexOf(':');
            if (separator <= 0 || separator == input.Length - 1)
                return false;
            host = input.Substring(0, separator).Trim();
            portText = input.Substring(separator + 1);

            return host.Length > 0 && host.IndexOf(':') < 0 &&
                   host.IndexOfAny(new[] { ' ', '\t', '\r', '\n' }) < 0 &&
                   int.TryParse(portText, out port) && port >= 1 && port <= 65535;
        }

        private static string ReadBoundedText(string path)
        {
            FileInfo info = new FileInfo(path);
            if (info.Length > MaxJsonBytes)
                throw new InvalidDataException("JSON file exceeds the 4 MB safety limit: " + path);
            return File.ReadAllText(path, Encoding.UTF8);
        }

        private static T Deserialize<T>(string json)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            using (MemoryStream stream = new MemoryStream(bytes))
            {
                DataContractJsonSerializer serializer = new DataContractJsonSerializer(typeof(T));
                return (T)serializer.ReadObject(stream);
            }
        }

        private static void WriteAtomic<T>(string path, T value)
        {
            string directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);
            string temporary = path + ".tmp." + Guid.NewGuid().ToString("N");
            try
            {
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    DataContractJsonSerializer serializer = new DataContractJsonSerializer(typeof(T));
                    serializer.WriteObject(stream, value);
                    stream.Flush(true);
                }
                if (File.Exists(path))
                    File.Replace(temporary, path, null);
                else
                    File.Move(temporary, path);
            }
            finally
            {
                if (File.Exists(temporary))
                    File.Delete(temporary);
            }
        }
    }
}

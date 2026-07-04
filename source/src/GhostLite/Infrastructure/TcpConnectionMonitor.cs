using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using GhostLite.Models;

namespace GhostLite.Infrastructure
{
    internal sealed class TcpConnectionMonitor
    {
        private const int AfInet = 2;
        private const int AfInet6 = 23;
        private const int ErrorInsufficientBuffer = 122;

        public IList<TcpConnectionEntry> Read()
        {
            List<TcpConnectionEntry> result = new List<TcpConnectionEntry>();
            result.AddRange(ReadIPv4());
            result.AddRange(ReadIPv6());
            return result;
        }

        public static NetworkObservation Evaluate(
            IEnumerable<TcpConnectionEntry> connections,
            IEnumerable<int> activePids,
            string proxyHost,
            int proxyPort)
        {
            HashSet<int> active = new HashSet<int>(activePids ?? new int[0]);
            List<TcpConnectionEntry> proxy = new List<TcpConnectionEntry>();
            List<TcpConnectionEntry> direct = new List<TcpConnectionEntry>();

            foreach (TcpConnectionEntry connection in connections ?? new TcpConnectionEntry[0])
            {
                if (connection == null || !active.Contains(connection.Pid))
                    continue;
                if (connection.RemotePort <= 0)
                    continue;

                if (IsObservableProxyState(connection.State) &&
                    IsProxyEndpoint(connection, proxyHost, proxyPort))
                    proxy.Add(connection);
                else if (IsDirectRiskState(connection.State) &&
                    IsExternalAddress(connection.RemoteAddress))
                    direct.Add(connection);
            }

            return NetworkObservation.Create(active.Count, proxy, direct);
        }

        private static IList<TcpConnectionEntry> ReadIPv4()
        {
            List<TcpConnectionEntry> result = new List<TcpConnectionEntry>();
            IntPtr buffer = IntPtr.Zero;
            int bufferSize = 0;
            uint status = GetExtendedTcpTable(
                IntPtr.Zero,
                ref bufferSize,
                true,
                AfInet,
                TcpTableClass.OwnerPidAll,
                0);

            if (status != ErrorInsufficientBuffer && status != 0)
                throw new Win32Exception((int)status);
            if (bufferSize <= 0)
                return result;

            try
            {
                buffer = Marshal.AllocHGlobal(bufferSize);
                status = GetExtendedTcpTable(
                    buffer,
                    ref bufferSize,
                    true,
                    AfInet,
                    TcpTableClass.OwnerPidAll,
                    0);
                if (status != 0)
                    throw new Win32Exception((int)status);

                int count = Marshal.ReadInt32(buffer);
                int rowSize = Marshal.SizeOf(typeof(MibTcpRowOwnerPid));
                IntPtr rowPointer = IntPtr.Add(buffer, 4);
                for (int i = 0; i < count; i++)
                {
                    MibTcpRowOwnerPid row = (MibTcpRowOwnerPid)Marshal.PtrToStructure(
                        rowPointer,
                        typeof(MibTcpRowOwnerPid));
                    result.Add(new TcpConnectionEntry
                    {
                        Pid = unchecked((int)row.OwningPid),
                        LocalAddress = new IPAddress(row.LocalAddr).ToString(),
                        LocalPort = ConvertPort(row.LocalPort),
                        RemoteAddress = new IPAddress(row.RemoteAddr).ToString(),
                        RemotePort = ConvertPort(row.RemotePort),
                        State = StateName(row.State)
                    });
                    rowPointer = IntPtr.Add(rowPointer, rowSize);
                }
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
            }
            return result;
        }

        private static IList<TcpConnectionEntry> ReadIPv6()
        {
            List<TcpConnectionEntry> result = new List<TcpConnectionEntry>();
            IntPtr buffer = IntPtr.Zero;
            int bufferSize = 0;
            uint status = GetExtendedTcpTable(
                IntPtr.Zero,
                ref bufferSize,
                true,
                AfInet6,
                TcpTableClass.OwnerPidAll,
                0);

            if (status != ErrorInsufficientBuffer && status != 0)
                throw new Win32Exception((int)status);
            if (bufferSize <= 0)
                return result;

            try
            {
                buffer = Marshal.AllocHGlobal(bufferSize);
                status = GetExtendedTcpTable(
                    buffer,
                    ref bufferSize,
                    true,
                    AfInet6,
                    TcpTableClass.OwnerPidAll,
                    0);
                if (status != 0)
                    throw new Win32Exception((int)status);

                int count = Marshal.ReadInt32(buffer);
                int rowSize = Marshal.SizeOf(typeof(MibTcp6RowOwnerPid));
                IntPtr rowPointer = IntPtr.Add(buffer, 4);
                for (int i = 0; i < count; i++)
                {
                    MibTcp6RowOwnerPid row = (MibTcp6RowOwnerPid)Marshal.PtrToStructure(
                        rowPointer,
                        typeof(MibTcp6RowOwnerPid));
                    result.Add(new TcpConnectionEntry
                    {
                        Pid = unchecked((int)row.OwningPid),
                        LocalAddress = FormatIPv6(row.LocalAddr, row.LocalScopeId),
                        LocalPort = ConvertPort(row.LocalPort),
                        RemoteAddress = FormatIPv6(row.RemoteAddr, row.RemoteScopeId),
                        RemotePort = ConvertPort(row.RemotePort),
                        State = StateName(row.State)
                    });
                    rowPointer = IntPtr.Add(rowPointer, rowSize);
                }
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
            }
            return result;
        }

        private static bool IsProxyEndpoint(TcpConnectionEntry connection, string proxyHost, int proxyPort)
        {
            if (connection.RemotePort != proxyPort || proxyPort <= 0)
                return false;
            if (string.Equals(connection.RemoteAddress, proxyHost, StringComparison.OrdinalIgnoreCase))
                return true;

            IPAddress remote;
            if (!IPAddress.TryParse(connection.RemoteAddress, out remote))
                return false;

            IPAddress proxy;
            if (IPAddress.TryParse(proxyHost ?? string.Empty, out proxy))
                return remote.Equals(proxy);

            return IsLocalhostName(proxyHost) && IPAddress.IsLoopback(remote);
        }

        private static bool IsExternalAddress(string value)
        {
            IPAddress address;
            if (!IPAddress.TryParse(value ?? string.Empty, out address))
                return false;
            if (IPAddress.IsLoopback(address))
                return false;

            byte[] bytes = address.GetAddressBytes();
            if (bytes.Length == 4)
            {
                if (bytes[0] == 0 || bytes[0] == 10 || bytes[0] == 127)
                    return false;
                if (bytes[0] == 169 && bytes[1] == 254)
                    return false;
                if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
                    return false;
                if (bytes[0] == 192 && bytes[1] == 168)
                    return false;
                if (bytes[0] >= 224)
                    return false;
                return true;
            }

            if (bytes.Length == 16)
            {
                if (address.Equals(IPAddress.IPv6Any) ||
                    address.Equals(IPAddress.IPv6None) ||
                    address.IsIPv6LinkLocal ||
                    address.IsIPv6Multicast ||
                    address.IsIPv6SiteLocal)
                    return false;
                if ((bytes[0] & 0xFE) == 0xFC)
                    return false;
                return true;
            }

            return false;
        }

        private static bool IsObservableProxyState(string state)
        {
            return string.Equals(state, "SynSent", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(state, "SynReceived", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(state, "Established", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(state, "CloseWait", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsDirectRiskState(string state)
        {
            return string.Equals(state, "SynSent", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(state, "SynReceived", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(state, "Established", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsLocalhostName(string value)
        {
            return string.Equals(value, "localhost", StringComparison.OrdinalIgnoreCase);
        }

        private static int ConvertPort(uint port)
        {
            byte[] bytes = BitConverter.GetBytes(port);
            return (bytes[0] << 8) + bytes[1];
        }

        private static string FormatIPv6(byte[] address, uint scopeId)
        {
            if (address == null)
                return string.Empty;
            IPAddress parsed = scopeId == 0
                ? new IPAddress(address)
                : new IPAddress(address, scopeId);
            return parsed.ToString();
        }

        private static string StateName(uint state)
        {
            switch (state)
            {
                case 1:
                    return "Closed";
                case 2:
                    return "Listen";
                case 3:
                    return "SynSent";
                case 4:
                    return "SynReceived";
                case 5:
                    return "Established";
                case 6:
                    return "FinWait1";
                case 7:
                    return "FinWait2";
                case 8:
                    return "CloseWait";
                case 9:
                    return "Closing";
                case 10:
                    return "LastAck";
                case 11:
                    return "TimeWait";
                case 12:
                    return "DeleteTcb";
                default:
                    return "Unknown";
            }
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int dwOutBufLen,
            bool sort,
            int ipVersion,
            TcpTableClass tblClass,
            uint reserved);

        private enum TcpTableClass
        {
            OwnerPidAll = 5
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MibTcpRowOwnerPid
        {
            public uint State;
            public uint LocalAddr;
            public uint LocalPort;
            public uint RemoteAddr;
            public uint RemotePort;
            public uint OwningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MibTcp6RowOwnerPid
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] LocalAddr;
            public uint LocalScopeId;
            public uint LocalPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] RemoteAddr;
            public uint RemoteScopeId;
            public uint RemotePort;
            public uint State;
            public uint OwningPid;
        }
    }
}

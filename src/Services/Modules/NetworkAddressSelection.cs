#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace ReportMate.WindowsClient.Services.Modules
{
    /// <summary>
    /// Normalizes address evidence and promotes a management candidate only when
    /// hostname resolution agrees with an address currently assigned to the host.
    /// </summary>
    public static class NetworkAddressSelection
    {
        /// <summary>
        /// Names the tunnel interfaces that Windows itself runs: Teredo, 6to4 and
        /// ISATAP, and any tunnel that has only a link-local IPv6 address and so
        /// carries no connection.
        /// </summary>
        public static HashSet<string> BuiltInTunnelInterfaces(IEnumerable<(string Interface, string Address)> rows)
        {
            return rows
                .Where(row => row.Interface.Length > 0)
                .GroupBy(row => row.Interface, StringComparer.OrdinalIgnoreCase)
                .Where(group =>
                {
                    var addresses = group
                        .Select(row => IPAddress.TryParse(row.Address, out var parsed) ? parsed : null)
                        .OfType<IPAddress>()
                        .ToList();
                    return addresses.Any(IsTransitionAddress)
                        || (addresses.Count > 0 && addresses.All(address => address.IsIPv6LinkLocal));
                })
                .Select(group => group.Key)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        private static bool IsTransitionAddress(IPAddress address)
        {
            if (address.AddressFamily != AddressFamily.InterNetworkV6) return false;
            var bytes = address.GetAddressBytes();
            return address.IsIPv6Teredo
                || (bytes[0] == 0x20 && bytes[1] == 0x02)                                  // 6to4, 2002::/16
                || ((bytes[8] | 0x02) == 0x02 && bytes[9] == 0 && bytes[10] == 0x5e && bytes[11] == 0xfe); // ISATAP
        }

        public static List<string> Normalize(IEnumerable<string?> addresses)
        {
            return addresses
                .Select(ParseUsable)
                .Where(address => address != null)
                .Cast<IPAddress>()
                .Distinct()
                .OrderBy(address => address.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
                .ThenBy(address => Convert.ToHexString(address.GetAddressBytes()), StringComparer.Ordinal)
                .Select(address => address.ToString())
                .ToList();
        }

        public static string SelectManagementAddress(
            IEnumerable<string?> localAddresses,
            IEnumerable<string?> hostnameAddresses)
        {
            var local = Normalize(localAddresses).ToHashSet(StringComparer.OrdinalIgnoreCase);
            return Normalize(hostnameAddresses).FirstOrDefault(local.Contains) ?? string.Empty;
        }

        private static IPAddress? ParseUsable(string? value)
        {
            if (string.IsNullOrWhiteSpace(value) || !IPAddress.TryParse(value, out var address))
            {
                return null;
            }

            if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
            {
                return null;
            }

            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                var bytes = address.GetAddressBytes();
                if ((bytes[0] == 169 && bytes[1] == 254) || bytes[0] >= 224)
                {
                    return null;
                }
            }
            else if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6SiteLocal)
                {
                    return null;
                }
            }
            else
            {
                return null;
            }

            return address;
        }
    }
}

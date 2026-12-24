#nullable enable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using ReportMate.WindowsClient.Models.Modules;

namespace ReportMate.WindowsClient.Services.Modules
{
    /// <summary>
    /// Identity module processor - User accounts, groups, and identity management
    /// Matches Mac client's IdentityModuleProcessor structure
    /// </summary>
    public class IdentityModuleProcessor : BaseModuleProcessor<IdentityData>
    {
        private readonly ILogger<IdentityModuleProcessor> _logger;
        private readonly IWmiHelperService _wmiHelperService;

        public override string ModuleId => "identity";

        public IdentityModuleProcessor(
            ILogger<IdentityModuleProcessor> logger,
            IWmiHelperService wmiHelperService)
        {
            _logger = logger;
            _wmiHelperService = wmiHelperService;
        }

        public override async Task<IdentityData> ProcessModuleAsync(
            Dictionary<string, List<Dictionary<string, object>>> osqueryResults, 
            string deviceId)
        {
            _logger.LogDebug("Processing Identity module for device {DeviceId}", deviceId);
            _logger.LogDebug("Available osquery result keys: {Keys}", string.Join(", ", osqueryResults.Keys));

            var data = new IdentityData
            {
                ModuleId = ModuleId,
                DeviceId = deviceId,
                CollectedAt = DateTime.UtcNow
            };

            // Process user accounts from osquery
            await ProcessUserAccounts(osqueryResults, data);

            // Process groups from osquery
            await ProcessGroups(osqueryResults, data);

            // Process logged-in users from osquery
            ProcessLoggedInUsers(osqueryResults, data);

            // Process login history from security events
            await ProcessLoginHistory(data);

            // Process RDP/Terminal Services session history
            await ProcessSessionHistory(data);

            // Process directory services, SSO state, and device identity from dsregcmd
            await ProcessDirectoryServices(data);

            // Entra PRT and Kerberos tickets as the signed-in user holds them
            await ProcessUserSsoState(data);

            // Process domain trust relationship
            await ProcessDomainTrust(data);

            // Process Windows Hello info
            await ProcessWindowsHelloInfo(osqueryResults, data);

            // Sign-in / access posture (consolidated from the Security module)
            await ProcessUacSettings(data);
            await ProcessLapsState(data);
            await ProcessPasswordPolicy(data);
            await ProcessTpmOwnership(data);
            ProcessAutoLoginPresence(data);

            // Build summary
            BuildSummary(data);

            _logger.LogInformation("Identity module processed - Users: {UserCount}, Groups: {GroupCount}, LoggedIn: {LoggedInCount}",
                data.Users.Count, data.Groups.Count, data.LoggedInUsers.Count);

            return data;
        }

        private async Task ProcessUserAccounts(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, IdentityData data)
        {
            // Try osquery users table first
            if (osqueryResults.TryGetValue("users", out var users) && users.Count > 0)
            {
                _logger.LogDebug("Processing {Count} users from osquery", users.Count);

                foreach (var user in users)
                {
                    var username = GetStringValue(user, "username");
                    if (string.IsNullOrEmpty(username)) continue;

                    // Skip low-numbered system accounts
                    var uidStr = GetStringValue(user, "uid");
                    if (int.TryParse(uidStr, out var uid) && uid < 500)
                        continue;

                    // Skip well-known built-in Windows accounts by SID RID (locale-independent)
                    // RID 500 = Administrator, RID 501 = Guest, RID 503 = DefaultAccount, RID 504 = WDAGUtilityAccount
                    var userSid = GetStringValue(user, "uuid");
                    if (Regex.IsMatch(userSid, @"-(500|501|503|504)$"))
                        continue;

                    var account = new UserAccount
                    {
                        Username = username,
                        FullName = GetStringValue(user, "description"),
                        Description = GetStringValue(user, "description"),
                        Sid = userSid,
                        HomeDirectory = GetStringValue(user, "directory"),
                        IsLocal = true
                    };

                    data.Users.Add(account);
                }
            }

            // Enhance with PowerShell for additional details
            await EnhanceUserAccountsWithPowerShell(data);
            
            // Collect Entra ID/Domain users from user profiles
            await CollectEntraAndDomainUsers(data);
        }

        private async Task EnhanceUserAccountsWithPowerShell(IdentityData data)
        {
            try
            {
                var script = @"
                    # Exclude well-known built-in Windows accounts by RID (locale-independent)
                    # RID 500 = Administrator, RID 501 = Guest, RID 503 = DefaultAccount, RID 504 = WDAGUtilityAccount
                    $users = Get-LocalUser | Where-Object { $_.SID -ne $null -and $_.SID.Value -notmatch '-(500|501|503|504)$' } | ForEach-Object {
                        $username = $_.Name
                        $isAdmin = $false
                        
                        try {
                            $adminGroup = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue
                            $isAdmin = ($adminGroup | Where-Object { $_.Name -match [regex]::Escape($username) }) -ne $null
                        } catch { }
                        
                        $groups = @()
                        try {
                            $allGroups = Get-LocalGroup
                            foreach ($group in $allGroups) {
                                try {
                                    $members = Get-LocalGroupMember -Group $group.Name -ErrorAction SilentlyContinue
                                    if ($members | Where-Object { $_.Name -match [regex]::Escape($username) }) {
                                        $groups += $group.Name
                                    }
                                } catch { }
                            }
                        } catch { }
                        
                        @{
                            Username = $_.Name
                            FullName = $_.FullName
                            Description = $_.Description
                            Sid = $_.SID.Value
                            IsEnabled = $_.Enabled
                            IsAdmin = $isAdmin
                            PasswordNeverExpires = $_.PasswordNeverExpires
                            UserCannotChangePassword = $_.UserMayNotChangePassword
                            PasswordRequired = $_.PasswordRequired
                            LastLogon = if ($_.LastLogon) { $_.LastLogon.ToString('o') } else { $null }
                            PasswordLastSet = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('o') } else { $null }
                            GroupMemberships = $groups
                            PrincipalSource = $_.PrincipalSource.ToString()
                        }
                    }
                    
                    $users | ConvertTo-Json -Depth 3 -Compress
                ";

                var result = await _wmiHelperService.ExecutePowerShellCommandAsync(script);

                if (!string.IsNullOrEmpty(result))
                {
                    var trimmedResult = result.Trim();
                    var jsonStart = FindJsonStart(trimmedResult);

                    if (jsonStart >= 0)
                    {
                        var jsonContent = trimmedResult.Substring(jsonStart);

                        using var document = JsonDocument.Parse(jsonContent);
                        var root = document.RootElement;

                        var elements = root.ValueKind == JsonValueKind.Array
                            ? root.EnumerateArray().ToList()
                            : new List<JsonElement> { root };

                        // Clear existing and rebuild with enhanced data
                        data.Users.Clear();

                        foreach (var userElement in elements)
                        {
                            // Defense-in-depth: skip built-in accounts by SID RID (locale-independent)
                            // 500=Administrator, 501=Guest, 503=DefaultAccount, 504=WDAGUtilityAccount
                            var elementSid = GetJsonStringValue(userElement, "Sid");
                            if (Regex.IsMatch(elementSid, @"-(500|501|503|504)$"))
                                continue;

                            var account = new UserAccount
                            {
                                Username = GetJsonStringValue(userElement, "Username"),
                                FullName = GetJsonStringValue(userElement, "FullName"),
                                Description = GetJsonStringValue(userElement, "Description"),
                                Sid = GetJsonStringValue(userElement, "Sid"),
                                IsDisabled = !GetJsonBoolValue(userElement, "IsEnabled"),
                                IsAdmin = GetJsonBoolValue(userElement, "IsAdmin"),
                                PasswordNeverExpires = GetJsonBoolValue(userElement, "PasswordNeverExpires"),
                                UserCannotChangePassword = GetJsonBoolValue(userElement, "UserCannotChangePassword"),
                                PasswordRequired = GetJsonBoolValue(userElement, "PasswordRequired"),
                                IsLocal = GetJsonStringValue(userElement, "PrincipalSource") == "Local"
                            };

                            // Parse dates
                            var lastLogon = GetJsonStringValue(userElement, "LastLogon");
                            if (!string.IsNullOrEmpty(lastLogon) && DateTime.TryParse(lastLogon, out var logonDate))
                            {
                                account.LastLogon = logonDate;
                            }

                            var pwdLastSet = GetJsonStringValue(userElement, "PasswordLastSet");
                            if (!string.IsNullOrEmpty(pwdLastSet) && DateTime.TryParse(pwdLastSet, out var pwdDate))
                            {
                                account.PasswordLastSet = pwdDate;
                            }

                            // Parse group memberships
                            if (userElement.TryGetProperty("GroupMemberships", out var groupsProp) &&
                                groupsProp.ValueKind == JsonValueKind.Array)
                            {
                                account.GroupMemberships = groupsProp.EnumerateArray()
                                    .Select(g => g.GetString() ?? "")
                                    .Where(g => !string.IsNullOrEmpty(g))
                                    .ToList();
                            }

                            data.Users.Add(account);
                        }

                        _logger.LogDebug("Enhanced {Count} user accounts with PowerShell data", data.Users.Count);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to enhance user accounts with PowerShell");
            }
        }

        /// <summary>
        /// Collect Entra ID and Domain users from Win32_UserProfile
        /// These users are not returned by Get-LocalUser but have logged into the device
        /// </summary>
        private async Task CollectEntraAndDomainUsers(IdentityData data)
        {
            try
            {
                // Get user profiles including Entra ID and domain users
                // SIDs starting with S-1-5-21- are domain/local users
                // SIDs starting with S-1-12-1- are Entra ID users
                var script = @"
                    $profiles = Get-CimInstance -ClassName Win32_UserProfile | Where-Object {
                        -not $_.Special -and
                        $_.LocalPath -like 'C:\Users\*' -and
                        $_.LocalPath -notlike '*\Public'
                    }

                    $existingLocalUsers = Get-LocalUser | Select-Object -ExpandProperty SID | ForEach-Object { $_.Value }

                    # Build a set of admin SIDs from the local Administrators group.
                    # Members include local users, domain users, and Entra ID users (SIDs S-1-12-1-*).
                    $adminSids = @{}
                    try {
                        Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
                            ForEach-Object { if ($_.SID -and $_.SID.Value) { $adminSids[$_.SID.Value] = $true } }
                    } catch { }

                    $users = foreach ($profile in $profiles) {
                        # Skip if this SID is already a local user
                        if ($existingLocalUsers -contains $profile.SID) { continue }
                        
                        $username = Split-Path $profile.LocalPath -Leaf
                        $sid = $profile.SID
                        
                        # Determine account type based on SID prefix
                        $accountType = 'Unknown'
                        $isLocal = $false
                        if ($sid -like 'S-1-12-1-*') {
                            $accountType = 'EntraID'
                        } elseif ($sid -like 'S-1-5-21-*') {
                            # Check if it's a domain account by looking at the SID structure
                            # Domain SIDs typically have a different domain identifier than local machine SID
                            $machineSid = (Get-LocalUser | Select-Object -First 1).SID.AccountDomainSid.Value
                            if ($sid.StartsWith($machineSid)) {
                                # This is a local account, skip (should be covered by Get-LocalUser)
                                continue
                            } else {
                                $accountType = 'Domain'
                            }
                        }
                        
                        # Try to get more user info from the profile registry
                        $displayName = $username
                        $upn = ''
                        
                        try {
                            $sidObject = New-Object System.Security.Principal.SecurityIdentifier($sid)
                            $account = $sidObject.Translate([System.Security.Principal.NTAccount])
                            $displayName = $account.Value
                            if ($displayName -like '*\*') {
                                $displayName = $displayName.Split('\')[1]
                            }
                        } catch { }
                        
                        # For Entra ID users, try to get UPN from registry
                        if ($accountType -eq 'EntraID') {
                            try {
                                $regPath = ""HKLM:\SOFTWARE\Microsoft\IdentityStore\Cache\$sid\IdentityCache\$sid""
                                if (Test-Path $regPath) {
                                    $upnReg = Get-ItemProperty -Path $regPath -Name 'UserName' -ErrorAction SilentlyContinue
                                    if ($upnReg) { $upn = $upnReg.UserName }
                                }
                            } catch { }
                        }
                        
                        @{
                            Username = $username
                            FullName = $displayName
                            Sid = $sid
                            HomeDirectory = $profile.LocalPath
                            AccountType = $accountType
                            IsLocal = $isLocal
                            IsAdmin = [bool]$adminSids[$sid]
                            LastUseTime = if ($profile.LastUseTime) { $profile.LastUseTime.ToString('o') } else { $null }
                            UserPrincipalName = $upn
                        }
                    }
                    
                    $users | ConvertTo-Json -Depth 2 -Compress
                ";

                var result = await _wmiHelperService.ExecutePowerShellCommandAsync(script);

                if (!string.IsNullOrEmpty(result))
                {
                    var trimmedResult = result.Trim();
                    var jsonStart = FindJsonStart(trimmedResult);

                    if (jsonStart >= 0)
                    {
                        var jsonContent = trimmedResult.Substring(jsonStart);

                        using var document = JsonDocument.Parse(jsonContent);
                        var root = document.RootElement;

                        var elements = root.ValueKind == JsonValueKind.Array
                            ? root.EnumerateArray().ToList()
                            : new List<JsonElement> { root };

                        var addedCount = 0;
                        foreach (var userElement in elements)
                        {
                            var sid = GetJsonStringValue(userElement, "Sid");
                            
                            // Skip if we already have this user (by SID)
                            if (data.Users.Any(u => u.Sid == sid))
                                continue;

                            var account = new UserAccount
                            {
                                Username = GetJsonStringValue(userElement, "Username"),
                                FullName = GetJsonStringValue(userElement, "FullName"),
                                Sid = sid,
                                HomeDirectory = GetJsonStringValue(userElement, "HomeDirectory"),
                                AccountType = GetJsonStringValue(userElement, "AccountType"),
                                IsLocal = false,
                                IsAdmin = GetJsonBoolValue(userElement, "IsAdmin"),
                                UserPrincipalName = GetJsonStringValue(userElement, "UserPrincipalName")
                            };

                            // Parse last use time as last logon
                            var lastUse = GetJsonStringValue(userElement, "LastUseTime");
                            if (!string.IsNullOrEmpty(lastUse) && DateTime.TryParse(lastUse, out var lastUseDate))
                            {
                                account.LastLogon = lastUseDate;
                            }

                            data.Users.Add(account);
                            addedCount++;
                        }

                        if (addedCount > 0)
                        {
                            _logger.LogInformation("Added {Count} Entra ID/Domain user accounts from user profiles", addedCount);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to collect Entra ID/Domain user accounts from profiles");
            }
        }

        private async Task ProcessGroups(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, IdentityData data)
        {
            // Try osquery groups table
            if (osqueryResults.TryGetValue("groups", out var groups) && groups.Count > 0)
            {
                _logger.LogDebug("Processing {Count} groups from osquery", groups.Count);

                foreach (var group in groups)
                {
                    var groupName = GetStringValue(group, "groupname");
                    if (string.IsNullOrEmpty(groupName)) continue;

                    var groupInfo = new GroupInfo
                    {
                        Name = groupName,
                        Sid = GetStringValue(group, "group_sid"),
                        Description = GetStringValue(group, "comment")
                    };

                    data.Groups.Add(groupInfo);
                }
            }

            // Enhance with PowerShell for group members
            await EnhanceGroupsWithPowerShell(data);
        }

        private async Task EnhanceGroupsWithPowerShell(IdentityData data)
        {
            try
            {
                var script = @"
                    # Get key groups with members
                    $keyGroups = @('Administrators', 'Remote Desktop Users', 'Users', 'Power Users', 'Backup Operators')
                    
                    $result = foreach ($groupName in $keyGroups) {
                        try {
                            $group = Get-LocalGroup -Name $groupName -ErrorAction SilentlyContinue
                            if ($group) {
                                $members = @()
                                try {
                                    $groupMembers = Get-LocalGroupMember -Group $groupName -ErrorAction SilentlyContinue
                                    $members = $groupMembers | ForEach-Object { $_.Name }
                                } catch { }
                                
                                @{
                                    Name = $group.Name
                                    Description = $group.Description
                                    Sid = $group.SID.Value
                                    Members = $members
                                    IsBuiltIn = ($group.PrincipalSource -eq 'Local')
                                }
                            }
                        } catch { }
                    }
                    
                    $result | ConvertTo-Json -Depth 3 -Compress
                ";

                var result = await _wmiHelperService.ExecutePowerShellCommandAsync(script);

                if (!string.IsNullOrEmpty(result))
                {
                    var trimmedResult = result.Trim();
                    var jsonStart = FindJsonStart(trimmedResult);

                    if (jsonStart >= 0)
                    {
                        var jsonContent = trimmedResult.Substring(jsonStart);

                        using var document = JsonDocument.Parse(jsonContent);
                        var root = document.RootElement;

                        var elements = root.ValueKind == JsonValueKind.Array
                            ? root.EnumerateArray().ToList()
                            : new List<JsonElement> { root };

                        // Clear and rebuild with enhanced data
                        data.Groups.Clear();

                        foreach (var groupElement in elements)
                        {
                            var groupInfo = new GroupInfo
                            {
                                Name = GetJsonStringValue(groupElement, "Name"),
                                Description = GetJsonStringValue(groupElement, "Description"),
                                Sid = GetJsonStringValue(groupElement, "Sid"),
                                IsBuiltIn = GetJsonBoolValue(groupElement, "IsBuiltIn")
                            };

                            // Parse members
                            if (groupElement.TryGetProperty("Members", out var membersProp) &&
                                membersProp.ValueKind == JsonValueKind.Array)
                            {
                                groupInfo.Members = membersProp.EnumerateArray()
                                    .Select(m => m.GetString() ?? "")
                                    .Where(m => !string.IsNullOrEmpty(m))
                                    .ToList();
                            }

                            data.Groups.Add(groupInfo);
                        }

                        _logger.LogDebug("Enhanced {Count} groups with PowerShell data", data.Groups.Count);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to enhance groups with PowerShell");
            }
        }

        private void ProcessLoggedInUsers(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, IdentityData data)
        {
            if (osqueryResults.TryGetValue("logged_in_users", out var loggedIn) && loggedIn.Count > 0)
            {
                _logger.LogDebug("Processing {Count} logged in users from osquery", loggedIn.Count);

                foreach (var session in loggedIn)
                {
                    var user = GetStringValue(session, "user");
                    if (string.IsNullOrEmpty(user)) continue;

                    var loggedInUser = new LoggedInUser
                    {
                        Username = user,
                        Domain = GetStringValue(session, "host"),
                        SessionType = GetStringValue(session, "tty"),
                        IsActive = true
                    };

                    // Parse time
                    var timeStr = GetStringValue(session, "time");
                    if (long.TryParse(timeStr, out var timestamp))
                    {
                        loggedInUser.LoginTime = DateTimeOffset.FromUnixTimeSeconds(timestamp).UtcDateTime;
                    }

                    // Parse session ID
                    var pidStr = GetStringValue(session, "pid");
                    if (int.TryParse(pidStr, out var pid))
                    {
                        loggedInUser.SessionId = pid;
                    }

                    data.LoggedInUsers.Add(loggedInUser);
                }
            }
        }

        private async Task ProcessLoginHistory(IdentityData data)
        {
            try
            {
                // Get recent interactive login events from Security event log
                // 4624 = Successful logon, 4625 = Failed logon, 4634 = Logoff, 4647 = User-initiated logoff
                // Filter to interactive logon types only (2, 7, 10, 11) to exclude service/network noise
                var script = @"
                    $logonEvents = @{}
                    $results = @()
                    
                    # Collect logons (4624) and logoffs (4634, 4647) for interactive sessions
                    $events = Get-WinEvent -FilterHashtable @{
                        LogName = 'Security'
                        Id = 4624, 4625, 4634, 4647
                    } -MaxEvents 1000 -ErrorAction SilentlyContinue | Sort-Object TimeCreated
                    
                    foreach ($evt in $events) {
                        $xml = [xml]$evt.ToXml()
                        $d = @{}
                        $xml.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
                        
                        $logonType = $d['LogonType']
                        # Only interactive sessions: 2=Interactive, 7=Unlock, 10=RemoteInteractive, 11=CachedInteractive
                        if ($logonType -notin @('2','7','10','11') -and $evt.Id -in @(4624,4625)) { continue }
                        
                        $username = $d['TargetUserName']
                        if (-not $username -or $username -eq '-' -or $username -like 'SYSTEM' -or $username -like 'UMFD-*' -or $username -like 'DWM-*' -or $username -like '*$') { continue }
                        
                        $logonId = $d['TargetLogonId']
                        
                        if ($evt.Id -eq 4624) {
                            # Store logon event keyed by LogonId for later matching with logoff
                            $logonEvents[$logonId] = @{
                                Username = $username
                                Domain = $d['TargetDomainName']
                                LogonType = $logonType
                                LoginTime = $evt.TimeCreated.ToString('o')
                                Source = $d['IpAddress']
                                LogonId = $logonId
                                EventId = $evt.Id
                            }
                        }
                        elseif ($evt.Id -in @(4634, 4647)) {
                            # Match logoff to logon by LogonId
                            if ($logonEvents.ContainsKey($logonId)) {
                                $logon = $logonEvents[$logonId]
                                $loginTime = [datetime]::Parse($logon.LoginTime)
                                $logoffTime = $evt.TimeCreated
                                $duration = $logoffTime - $loginTime
                                
                                $durationStr = ''
                                if ($duration.TotalDays -ge 1) {
                                    $durationStr = '{0}d {1}h {2}m' -f [int]$duration.TotalDays, $duration.Hours, $duration.Minutes
                                } elseif ($duration.TotalHours -ge 1) {
                                    $durationStr = '{0}h {1}m' -f [int]$duration.TotalHours, $duration.Minutes
                                } else {
                                    $durationStr = '{0}m' -f [math]::Max(1, [int]$duration.TotalMinutes)
                                }
                                
                                $results += @{
                                    Username = $logon.Username
                                    Domain = $logon.Domain
                                    LogonType = $logon.LogonType
                                    LoginTime = $logon.LoginTime
                                    LogoutTime = $logoffTime.ToString('o')
                                    Duration = $durationStr
                                    Source = $logon.Source
                                    EventId = 4624
                                    Success = $true
                                    EventType = 'Logon'
                                }
                                $logonEvents.Remove($logonId)
                            }
                        }
                        elseif ($evt.Id -eq 4625) {
                            $results += @{
                                Username = $username
                                Domain = $d['TargetDomainName']
                                LogonType = $logonType
                                LoginTime = $evt.TimeCreated.ToString('o')
                                LogoutTime = $null
                                Duration = ''
                                Source = $d['IpAddress']
                                EventId = 4625
                                Success = $false
                                EventType = 'Failed'
                            }
                        }
                    }
                    
                    # Add unmatched logons (still active or logoff not captured)
                    foreach ($logon in $logonEvents.Values) {
                        $results += @{
                            Username = $logon.Username
                            Domain = $logon.Domain
                            LogonType = $logon.LogonType
                            LoginTime = $logon.LoginTime
                            LogoutTime = $null
                            Duration = ''
                            Source = $logon.Source
                            EventId = 4624
                            Success = $true
                            EventType = 'Logon'
                        }
                    }
                    
                    # Sort by login time descending and take newest 200
                    $results | Sort-Object { [datetime]::Parse($_.LoginTime) } -Descending | Select-Object -First 200 | ConvertTo-Json -Depth 2 -Compress
                ";

                var result = await _wmiHelperService.ExecutePowerShellCommandAsync(script);

                if (!string.IsNullOrEmpty(result))
                {
                    var trimmedResult = result.Trim();
                    var jsonStart = FindJsonStart(trimmedResult);

                    if (jsonStart >= 0)
                    {
                        var jsonContent = trimmedResult.Substring(jsonStart);

                        using var document = JsonDocument.Parse(jsonContent);
                        var root = document.RootElement;

                        var elements = root.ValueKind == JsonValueKind.Array
                            ? root.EnumerateArray().ToList()
                            : new List<JsonElement> { root };

                        foreach (var eventElement in elements)
                        {
                            var username = GetJsonStringValue(eventElement, "Username");
                            if (string.IsNullOrEmpty(username) || username == "-" || username == "SYSTEM")
                                continue;

                            var entry = new LoginHistoryEntry
                            {
                                Username = username,
                                EventId = GetJsonIntValue(eventElement, "EventId"),
                                Success = GetJsonBoolValue(eventElement, "Success"),
                                Source = GetJsonStringValue(eventElement, "Source"),
                                EventType = GetJsonStringValue(eventElement, "EventType"),
                                Duration = GetJsonStringValue(eventElement, "Duration")
                            };

                            // Parse login timestamp
                            var loginTimeStr = GetJsonStringValue(eventElement, "LoginTime");
                            if (!string.IsNullOrEmpty(loginTimeStr) && DateTime.TryParse(loginTimeStr, out var loginTime))
                            {
                                entry.Timestamp = loginTime;
                            }

                            // Parse logout timestamp
                            var logoutTimeStr = GetJsonStringValue(eventElement, "LogoutTime");
                            if (!string.IsNullOrEmpty(logoutTimeStr) && DateTime.TryParse(logoutTimeStr, out var logoutTime))
                            {
                                entry.LogoutTime = logoutTime;
                            }

                            // Map logon type
                            var logonType = GetJsonStringValue(eventElement, "LogonType");
                            entry.LogonType = MapLogonType(logonType);

                            // Source IP
                            var source = GetJsonStringValue(eventElement, "Source");
                            if (!string.IsNullOrEmpty(source) && source != "-")
                            {
                                entry.SourceIp = source;
                            }

                            data.LoginHistory.Add(entry);
                        }

                        _logger.LogDebug("Collected {Count} login history entries with duration data", data.LoginHistory.Count);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to collect login history");
            }
        }

        private string MapLogonType(string logonType)
        {
            return logonType switch
            {
                "2" => "Interactive",
                "3" => "Network",
                "4" => "Batch",
                "5" => "Service",
                "7" => "Unlock",
                "8" => "NetworkCleartext",
                "9" => "NewCredentials",
                "10" => "RemoteInteractive",
                "11" => "CachedInteractive",
                _ => logonType
            };
        }

        /// <summary>
        /// Collect RDP session history from TerminalServices-LocalSessionManager event log.
        /// Event 21 = Session logon, Event 23 = Session logoff,
        /// Event 24 = Session disconnected, Event 25 = Session reconnected.
        /// This log is more reliable for RDP sessions and retains data longer than the Security log.
        /// </summary>
        private async Task ProcessSessionHistory(IdentityData data)
        {
            try
            {
                var script = @"
                    $logons = @{}
                    $results = @()

                    $events = Get-WinEvent -FilterHashtable @{
                        LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
                        Id = 21, 23, 24, 25
                    } -ErrorAction SilentlyContinue | Sort-Object TimeCreated

                    foreach ($evt in $events) {
                        $xml = [xml]$evt.ToXml()
                        $ns = New-Object Xml.XmlNamespaceManager($xml.NameTable)
                        $ns.AddNamespace('e', 'http://schemas.microsoft.com/win/2004/08/events/event')
                        $user = $xml.SelectSingleNode('//e:UserData//e:User', $ns)
                        $addr = $xml.SelectSingleNode('//e:UserData//e:Address', $ns)
                        $sess = $xml.SelectSingleNode('//e:UserData//e:SessionID', $ns)

                        $username = if ($user) { $user.InnerText } else { '' }
                        $source = if ($addr) { $addr.InnerText } else { '' }
                        $sessionId = if ($sess) { $sess.InnerText } else { '0' }

                        if (-not $username -or $username -eq 'SYSTEM') { continue }

                        $key = ""$username|$sessionId""

                        if ($evt.Id -eq 21) {
                            $logons[$key] = @{
                                Username = $username
                                SessionId = $sessionId
                                LoginTime = $evt.TimeCreated.ToString('o')
                                Source = $source
                            }
                        }
                        elseif ($evt.Id -in @(23, 24)) {
                            $endType = if ($evt.Id -eq 23) { 'Logoff' } else { 'Disconnect' }
                            if ($logons.ContainsKey($key)) {
                                $logon = $logons[$key]
                                $start = [datetime]::Parse($logon.LoginTime)
                                $end = $evt.TimeCreated
                                $dur = $end - $start
                                $durStr = ''
                                if ($dur.TotalDays -ge 1) { $durStr = '{0}d {1}h {2}m' -f [int]$dur.TotalDays, $dur.Hours, $dur.Minutes }
                                elseif ($dur.TotalHours -ge 1) { $durStr = '{0}h {1}m' -f [int]$dur.TotalHours, $dur.Minutes }
                                else { $durStr = '{0}m' -f [math]::Max(1, [int]$dur.TotalMinutes) }
                                $results += @{
                                    Username = $logon.Username
                                    LoginTime = $logon.LoginTime
                                    EndTime = $end.ToString('o')
                                    Duration = $durStr
                                    DurationMinutes = [math]::Round($dur.TotalMinutes, 1)
                                    EventId = 21
                                    EventType = $endType
                                    SessionId = [int]$logon.SessionId
                                    Source = $logon.Source
                                }
                                $logons.Remove($key)
                            }
                        }
                    }

                    # Add unmatched logons (still active)
                    foreach ($logon in $logons.Values) {
                        $results += @{
                            Username = $logon.Username
                            LoginTime = $logon.LoginTime
                            EndTime = $null
                            Duration = ''
                            DurationMinutes = 0
                            EventId = 21
                            EventType = 'Active'
                            SessionId = [int]$logon.SessionId
                            Source = $logon.Source
                        }
                    }

                    $results | Sort-Object { [datetime]::Parse($_.LoginTime) } -Descending | ConvertTo-Json -Depth 2 -Compress
                ";

                var result = await _wmiHelperService.ExecutePowerShellCommandAsync(script);

                if (!string.IsNullOrEmpty(result))
                {
                    var trimmedResult = result.Trim();
                    var jsonStart = FindJsonStart(trimmedResult);

                    if (jsonStart >= 0)
                    {
                        var jsonContent = trimmedResult.Substring(jsonStart);
                        using var document = JsonDocument.Parse(jsonContent);
                        var root = document.RootElement;

                        var elements = root.ValueKind == JsonValueKind.Array
                            ? root.EnumerateArray().ToList()
                            : new List<JsonElement> { root };

                        foreach (var el in elements)
                        {
                            var username = GetJsonStringValue(el, "Username");
                            if (string.IsNullOrEmpty(username)) continue;

                            var entry = new SessionHistoryEntry
                            {
                                Username = username,
                                EventId = GetJsonIntValue(el, "EventId"),
                                EventType = GetJsonStringValue(el, "EventType"),
                                Duration = GetJsonStringValue(el, "Duration"),
                                DurationMinutes = GetJsonDoubleValue(el, "DurationMinutes"),
                                SessionId = GetJsonIntValue(el, "SessionId"),
                                SourceAddress = GetJsonStringValue(el, "Source")
                            };

                            var loginTimeStr = GetJsonStringValue(el, "LoginTime");
                            if (!string.IsNullOrEmpty(loginTimeStr) && DateTime.TryParse(loginTimeStr, out var loginTime))
                                entry.Timestamp = loginTime;

                            var endTimeStr = GetJsonStringValue(el, "EndTime");
                            if (!string.IsNullOrEmpty(endTimeStr) && DateTime.TryParse(endTimeStr, out var endTime))
                                entry.EndTime = endTime;

                            data.SessionHistory.Add(entry);
                        }

                        _logger.LogDebug("Collected {Count} TerminalServices session history entries", data.SessionHistory.Count);
                    }
                }

                // Build session summary
                BuildSessionSummary(data);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to collect TerminalServices session history");
            }
        }

        private void BuildSessionSummary(IdentityData data)
        {
            var completed = data.SessionHistory
                .Where(s => s.DurationMinutes > 0)
                .ToList();

            data.SessionSummary.TotalSessions = data.SessionHistory.Count;
            data.SessionSummary.UniqueUsers = data.SessionHistory
                .Select(s => s.Username)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();

            if (completed.Count > 0)
            {
                data.SessionSummary.AvgSessionMinutes = Math.Round(completed.Average(s => s.DurationMinutes), 1);

                var sorted = completed.OrderBy(s => s.DurationMinutes).ToList();
                data.SessionSummary.MedianSessionMinutes = Math.Round(sorted[sorted.Count / 2].DurationMinutes, 1);
            }

            if (data.SessionHistory.Count > 0)
            {
                data.SessionSummary.OldestSession = data.SessionHistory.Min(s => s.Timestamp);
                data.SessionSummary.NewestSession = data.SessionHistory.Max(s => s.Timestamp);
            }

            // Sessions by hour of day
            foreach (var group in data.SessionHistory.GroupBy(s => s.Timestamp.Hour))
            {
                data.SessionSummary.SessionsByHour[group.Key.ToString("D2")] = group.Count();
            }

            // Sessions by day of week
            foreach (var group in data.SessionHistory.GroupBy(s => s.Timestamp.DayOfWeek))
            {
                data.SessionSummary.SessionsByDayOfWeek[group.Key.ToString()] = group.Count();
            }

            _logger.LogInformation("Session summary: {Total} sessions, {Users} unique users, avg {Avg}m, median {Median}m",
                data.SessionSummary.TotalSessions,
                data.SessionSummary.UniqueUsers,
                data.SessionSummary.AvgSessionMinutes,
                data.SessionSummary.MedianSessionMinutes);
        }

        private async Task ProcessDirectoryServices(IdentityData data)
        {
            bool? wmiPartOfDomain = null;
            string wmiDomain = string.Empty;
            string? dsregOutput = null;

            try
            {
                // Domain/workgroup from WMI. A failure leaves PartOfDomain null (unknown) rather
                // than false, so a slow or broken WMI provider never reads as "not joined".
                // Win32_ComputerSystem.Domain is the DNS domain on a joined machine; the old
                // $env:USERDNSDOMAIN is empty under SYSTEM, which is how the runner runs.
                var domainScript = @"
                    $result = @{
                        PartOfDomain = $null
                        Domain = ''
                        Workgroup = ''
                        Error = ''
                    }
                    try {
                        $computerSystem = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop
                        $result.PartOfDomain = [bool]$computerSystem.PartOfDomain
                        if ($computerSystem.PartOfDomain) {
                            $result.Domain = [string]$computerSystem.Domain
                        } else {
                            $result.Workgroup = [string]$computerSystem.Workgroup
                        }
                    } catch {
                        $result.Error = $_.Exception.Message
                    }
                    $result | ConvertTo-Json -Compress
                ";

                var domainResult = await _wmiHelperService.ExecutePowerShellCommandAsync(domainScript, TimeSpan.FromSeconds(60));
                if (!string.IsNullOrEmpty(domainResult))
                {
                    var trimmed = domainResult.Trim();
                    var jsonStart = trimmed.IndexOf('{');
                    if (jsonStart >= 0)
                    {
                        using var document = JsonDocument.Parse(trimmed.Substring(jsonStart));
                        var root = document.RootElement;
                        if (root.TryGetProperty("PartOfDomain", out var pod))
                        {
                            if (pod.ValueKind == JsonValueKind.True) wmiPartOfDomain = true;
                            else if (pod.ValueKind == JsonValueKind.False) wmiPartOfDomain = false;
                        }
                        wmiDomain = GetJsonStringValue(root, "Domain");
                        data.DirectoryServices.Workgroup = GetJsonStringValue(root, "Workgroup");
                        var wmiError = GetJsonStringValue(root, "Error");
                        if (!string.IsNullOrEmpty(wmiError))
                            _logger.LogWarning("Win32_ComputerSystem query failed; domain join state from WMI is unknown: {Error}", wmiError);
                    }
                }
                else
                {
                    _logger.LogWarning("Win32_ComputerSystem query returned nothing; domain join state from WMI is unknown");
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to read domain join state from WMI");
            }

            try
            {
                // Get full dsregcmd output and parse all sections in C#
                dsregOutput = await _wmiHelperService.ExecutePowerShellCommandAsync("dsregcmd /status");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "dsregcmd /status failed");
            }

            // dsregcmd's DomainJoined is the second witness: either one saying yes is enough.
            var dsregDomainJoined = DomainTrustClassifier.ParseDsregDomainJoined(dsregOutput);
            var ad = data.DirectoryServices.ActiveDirectory;
            ad.IsDomainJoined = DomainTrustClassifier.CombineJoinState(wmiPartOfDomain, dsregDomainJoined);
            if (ad.IsDomainJoined == true)
            {
                // dsregcmd only has the NetBIOS name, so it fills DomainName when WMI could
                // not answer but never DnsDomainName.
                ad.DomainName = !string.IsNullOrEmpty(wmiDomain)
                    ? wmiDomain
                    : ParseDsregString(ExtractDsregSection(dsregOutput ?? string.Empty, "Device State"), "DomainName");
                ad.DnsDomainName = wmiDomain;
                data.DirectoryServices.Workgroup = string.Empty;
            }
            if (wmiPartOfDomain != dsregDomainJoined && wmiPartOfDomain.HasValue && dsregDomainJoined.HasValue)
            {
                _logger.LogInformation("Domain join witnesses disagree: WMI PartOfDomain={Wmi}, dsregcmd DomainJoined={Dsreg}; reporting joined",
                    wmiPartOfDomain, dsregDomainJoined);
            }

            try
            {
                if (string.IsNullOrEmpty(dsregOutput))
                {
                    _logger.LogWarning("dsregcmd /status returned no output");
                    return;
                }

                // Parse Device State section for join status
                var deviceStateSection = ExtractDsregSection(dsregOutput, "Device State");
                if (!string.IsNullOrEmpty(deviceStateSection))
                {
                    data.DirectoryServices.EntraId.IsEntraJoined = ParseDsregBool(deviceStateSection, "AzureAdJoined");
                    data.DirectoryServices.EntraId.IsEntraRegistered = ParseDsregBool(deviceStateSection, "WorkplaceJoined");
                }

                // Parse Tenant Details section
                var tenantSection = ExtractDsregSection(dsregOutput, "Tenant Details");
                if (!string.IsNullOrEmpty(tenantSection))
                {
                    data.DirectoryServices.EntraId.TenantId = ParseDsregString(tenantSection, "TenantId");
                    data.DirectoryServices.EntraId.TenantName = ParseDsregString(tenantSection, "TenantName");
                }

                // Parse Device Details section for certificate and auth info
                var deviceDetailsSection = ExtractDsregSection(dsregOutput, "Device Details");
                if (!string.IsNullOrEmpty(deviceDetailsSection))
                {
                    data.DirectoryServices.EntraId.DeviceId = ParseDsregString(deviceDetailsSection, "DeviceId");
                    data.DirectoryServices.EntraId.Thumbprint = ParseDsregString(deviceDetailsSection, "Thumbprint");
                    data.DirectoryServices.EntraId.DeviceCertificateValidity = ParseDsregString(deviceDetailsSection, "DeviceCertificateValidity");
                    data.DirectoryServices.EntraId.DeviceAuthStatus = ParseDsregString(deviceDetailsSection, "DeviceAuthStatus");
                }

                // Parse SSO State section
                var ssoSection = ExtractDsregSection(dsregOutput, "SSO State");
                if (!string.IsNullOrEmpty(ssoSection))
                {
                    data.SsoState.EntraPrt = ParseDsregBool(ssoSection, "AzureAdPrt");
                    data.SsoState.EnterprisePrt = ParseDsregBool(ssoSection, "EnterprisePrt");
                    data.SsoState.OnPremTgt = ParseDsregBool(ssoSection, "OnPremTgt");
                    data.SsoState.CloudTgt = ParseDsregBool(ssoSection, "CloudTgt");
                    data.SsoState.EntraPrtAuthority = ParseDsregString(ssoSection, "AzureAdPrtAuthority");
                    data.SsoState.EnterprisePrtAuthority = ParseDsregString(ssoSection, "EnterprisePrtAuthority");
                    data.SsoState.KerbTopLevelNames = ParseDsregString(ssoSection, "KerbTopLevelNames");

                    var prtUpdateTime = ParseDsregString(ssoSection, "AzureAdPrtUpdateTime");
                    if (!string.IsNullOrEmpty(prtUpdateTime))
                    {
                        if (DateTime.TryParse(prtUpdateTime, out var updateTime))
                            data.SsoState.EntraPrtUpdateTime = updateTime.ToUniversalTime();
                        else if (DateTime.TryParseExact(prtUpdateTime, "yyyy-MM-dd HH:mm:ss.fff UTC", null, DateTimeStyles.AssumeUniversal, out updateTime))
                            data.SsoState.EntraPrtUpdateTime = updateTime.ToUniversalTime();
                    }

                    var prtExpiryTime = ParseDsregString(ssoSection, "AzureAdPrtExpiryTime");
                    if (!string.IsNullOrEmpty(prtExpiryTime))
                    {
                        if (DateTime.TryParse(prtExpiryTime, out var expiryTime))
                            data.SsoState.EntraPrtExpiryTime = expiryTime.ToUniversalTime();
                        else if (DateTime.TryParseExact(prtExpiryTime, "yyyy-MM-dd HH:mm:ss.fff UTC", null, DateTimeStyles.AssumeUniversal, out expiryTime))
                            data.SsoState.EntraPrtExpiryTime = expiryTime.ToUniversalTime();
                    }
                }

                _logger.LogDebug("Directory services: DomainJoined={IsDomain}, EntraJoined={IsEntra}, CloudTgt={CloudTgt}, EntraPrt={EntraPrt}",
                    data.DirectoryServices.ActiveDirectory.IsDomainJoined,
                    data.DirectoryServices.EntraId.IsEntraJoined,
                    data.SsoState.CloudTgt,
                    data.SsoState.EntraPrt);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to collect directory services info");
            }
        }

        private static readonly TimeSpan TrustCommandTimeout = TimeSpan.FromSeconds(60);

        private static readonly string RepairStampPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ManagedReports", "cache", "domain_trust_repair.txt");

        /// <summary>
        /// SSO State (PRT, cloud and on-prem TGT) as the signed-in user sees it. The runner
        /// normally runs as SYSTEM, which holds no PRT, so dsregcmd is run in the user's
        /// session. With nobody signed in the state is "notAvailable", never false.
        /// </summary>
        private async Task ProcessUserSsoState(IdentityData data)
        {
            var state = data.UserSsoState;
            state.CollectedAt = DateTime.UtcNow;
            try
            {
                string? output;
                if (!UserSessionProcess.IsLocalSystem())
                {
                    using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
                    state.UserName = identity.Name;
                    state.Context = "currentProcess";
                    output = await _wmiHelperService.ExecutePowerShellCommandAsync("dsregcmd /status");
                }
                else
                {
                    var session = UserSessionProcess.FindSignedInSession();
                    if (session == null)
                    {
                        state.Status = "notAvailable";
                        state.Reason = "No user is signed in";
                        return;
                    }
                    state.UserName = session.Value.UserName;
                    state.SessionId = session.Value.SessionId;
                    state.Context = "userSession";
                    var run = await UserSessionProcess.RunSystemToolAsync(
                        session.Value.SessionId, session.Value.UserName, "dsregcmd.exe", "/status", TimeSpan.FromSeconds(60));
                    if (run == null)
                    {
                        state.Status = "notAvailable";
                        state.Reason = "The signed-in session has no user token";
                        return;
                    }
                    if (run.TimedOut)
                    {
                        state.Status = "failed";
                        state.Reason = "dsregcmd did not finish within 60 seconds";
                        return;
                    }
                    output = run.Output;
                }

                if (string.IsNullOrWhiteSpace(output) || !DsregStatus.ReadSsoState(output, state))
                {
                    state.Status = "failed";
                    state.Reason = "dsregcmd reported no SSO State";
                    return;
                }
                state.Status = "collected";
                _logger.LogInformation("User SSO state: Prt={Prt} CloudTgt={CloudTgt} OnPremTgt={OnPremTgt} Expires={Expiry}",
                    state.EntraPrt, state.CloudTgt, state.OnPremTgt, state.EntraPrtExpiryTime);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "User SSO state collection failed");
                state.Status = "failed";
                state.Reason = ex.Message;
            }
        }

        private async Task ProcessDomainTrust(IdentityData data)
        {
            var trust = data.DomainTrust;
            var joined = data.DirectoryServices.ActiveDirectory.IsDomainJoined;

            if (joined == false)
            {
                trust.TrustStatus = DomainTrustStatus.NotApplicable;
                return;
            }
            if (joined is null)
            {
                trust.TrustStatus = DomainTrustStatus.Unknown;
                trust.ErrorMessage = "Domain join state could not be determined";
                return;
            }

            try
            {
                _logger.LogDebug("Checking domain trust relationship");
                trust.LastChecked = DateTime.UtcNow;

                var domain = data.DirectoryServices.ActiveDirectory.DnsDomainName;
                if (string.IsNullOrEmpty(domain)) domain = data.DirectoryServices.ActiveDirectory.DomainName;
                trust.DomainName = domain;

                var secureChannel = await TestSecureChannelAsync();

                string? dcName = null;
                string? scQuery = null;
                bool? machineKerberos = null;
                if (!string.IsNullOrEmpty(domain))
                {
                    // /force skips the locator cache, so a laptop off the network does not
                    // look like it found the DC it last saw.
                    var dsGetDc = await RunToolAsync("nltest.exe", $"/dsgetdc:{domain} /force");
                    dcName = DomainTrustClassifier.ParseDsGetDc(dsGetDc?.Output);

                    var scQueryRun = await RunToolAsync("nltest.exe", $"/sc_query:{domain}");
                    scQuery = DomainTrustClassifier.ParseScQuery(scQueryRun?.Output);

                    // The runner is SYSTEM, whose logon session (0x3e7) is the machine account's.
                    var klist = await RunToolAsync("klist.exe", $"-li 0x3e7 get krbtgt/{domain}");
                    machineKerberos = klist is null || klist.TimedOut
                        ? null
                        : DomainTrustClassifier.ParseKlistKrbtgt(klist.Output, klist.ExitCode);
                }

                var evidence = new DomainTrustEvidence
                {
                    SecureChannelValid = secureChannel.Valid,
                    DcFound = !string.IsNullOrEmpty(dcName),
                    ScQueryStatus = scQuery,
                    MachineKerberos = machineKerberos,
                    // Without a domain name none of the DC checks could run.
                    ProbeFailed = string.IsNullOrEmpty(domain) && secureChannel.Valid != true,
                };

                if (DomainTrustClassifier.ShouldAttemptRepair(evidence))
                {
                    var lastAttempt = ReadRepairStamp();
                    if (DomainTrustClassifier.RepairAllowed(lastAttempt, DateTime.UtcNow))
                    {
                        // Stamp first, so a run that dies mid-repair still counts against the throttle.
                        WriteRepairStamp(DateTime.UtcNow);
                        _logger.LogInformation("Secure channel is down while a DC answers and Kerberos works; re-establishing it with nltest /sc_verify");

                        // Re-establishes the Netlogon channel only. Never resets the machine
                        // password, rejoins or unjoins.
                        var verify = await RunToolAsync("nltest.exe", $"/sc_verify:{domain}");
                        var after = await TestSecureChannelAsync();
                        evidence = evidence with
                        {
                            RepairAttempted = true,
                            ScVerifyStatus = DomainTrustClassifier.ParseScVerify(verify?.Output),
                            SecureChannelValidAfterRepair = after.Valid,
                        };
                        if (after.Valid != true && !string.IsNullOrEmpty(after.Message))
                            secureChannel = secureChannel with { Message = after.Message };
                    }
                    else
                    {
                        _logger.LogInformation("Secure channel repair skipped: last attempt at {LastAttempt:u} is within {Hours}h",
                            lastAttempt, DomainTrustClassifier.RepairInterval.TotalHours);
                    }
                }

                trust.TrustStatus = DomainTrustClassifier.Classify(evidence);
                trust.SecureChannelValid = evidence.SecureChannelValid;
                trust.DomainController = dcName ?? string.Empty;
                trust.DcReachable = DomainTrustClassifier.IsDcReachable(evidence);
                trust.ScQueryStatus = evidence.ScQueryStatus;
                trust.MachineKerberos = evidence.MachineKerberos;
                trust.RepairAttempted = evidence.RepairAttempted;
                trust.ScVerifyStatus = evidence.ScVerifyStatus;
                trust.Repaired = DomainTrustClassifier.Repaired(evidence);
                if (trust.Repaired) trust.RepairedAt = DateTime.UtcNow;
                trust.ComputerAccountExists = trust.TrustStatus == DomainTrustStatus.Healthy || evidence.MachineKerberos == true;
                trust.ErrorMessage = trust.TrustStatus == DomainTrustStatus.Healthy ? string.Empty : secureChannel.Message ?? string.Empty;

                if (!string.IsNullOrEmpty(dcName))
                    data.DirectoryServices.ActiveDirectory.DomainController = dcName;

                _logger.LogInformation(
                    "Domain trust: Status={TrustStatus}, SecureChannel={SecureChannel}, DcReachable={DcReachable}, ScQuery={ScQuery}, MachineKerberos={Kerberos}, Repaired={Repaired}",
                    trust.TrustStatus, trust.SecureChannelValid, trust.DcReachable, trust.ScQueryStatus, trust.MachineKerberos, trust.Repaired);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to check domain trust relationship");
                trust.TrustStatus = DomainTrustStatus.Unknown;
                trust.ErrorMessage = ex.Message;
            }
        }

        private sealed record SecureChannelResult(bool? Valid, string? Message);

        /// <summary>
        /// Test-ComputerSecureChannel, with its verbose stream captured: on a False result the
        /// verbose message is the only explanation the cmdlet gives.
        /// </summary>
        private async Task<SecureChannelResult> TestSecureChannelAsync()
        {
            const string script = @"
try {
    $out = Test-ComputerSecureChannel -Verbose -ErrorAction Stop 4>&1
    foreach ($o in $out) {
        if ($o -is [System.Management.Automation.VerboseRecord]) {
            Write-Output (""VERBOSE:"" + ($o.Message -replace '[\r\n]+', ' '))
        } elseif ($o -is [bool]) {
            Write-Output ""TRUST:$o""
        }
    }
} catch {
    Write-Output (""ERROR:"" + ($_.Exception.Message -replace '[\r\n]+', ' '))
}
";
            var output = await _wmiHelperService.ExecutePowerShellCommandAsync(script, TimeSpan.FromSeconds(90));
            if (string.IsNullOrEmpty(output)) return new SecureChannelResult(null, null);

            bool? valid = null;
            string? message = null;
            foreach (var raw in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var line = raw.Trim();
                if (line.StartsWith("TRUST:", StringComparison.Ordinal))
                {
                    var v = line.Substring(6).Trim();
                    if (v.Equals("True", StringComparison.OrdinalIgnoreCase)) valid = true;
                    else if (v.Equals("False", StringComparison.OrdinalIgnoreCase)) valid = false;
                }
                else if (line.StartsWith("VERBOSE:", StringComparison.Ordinal))
                {
                    message = line.Substring(8).Trim();
                }
                else if (line.StartsWith("ERROR:", StringComparison.Ordinal))
                {
                    // An exception is not evidence of a broken trust: leave the result unknown.
                    message = line.Substring(6).Trim();
                    _logger.LogWarning("Test-ComputerSecureChannel threw: {Error}", message);
                }
            }
            return new SecureChannelResult(valid, message);
        }

        private async Task<BoundedProcessResult?> RunToolAsync(string fileName, string arguments)
        {
            try
            {
                var run = await BoundedProcess.RunAsync(new ProcessStartInfo(fileName, arguments), TrustCommandTimeout);
                if (run.TimedOut)
                {
                    _logger.LogWarning("{FileName} {Arguments} did not finish within {Seconds:N0}s and was stopped",
                        fileName, arguments, TrustCommandTimeout.TotalSeconds);
                }
                return run;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to run {FileName} {Arguments}", fileName, arguments);
                return null;
            }
        }

        private DateTime? ReadRepairStamp()
        {
            try
            {
                if (!File.Exists(RepairStampPath)) return null;
                var text = File.ReadAllText(RepairStampPath).Trim();
                return DateTime.TryParse(text, CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var stamp)
                    ? stamp
                    : null;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Could not read the secure channel repair stamp");
                return null;
            }
        }

        private void WriteRepairStamp(DateTime whenUtc)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(RepairStampPath)!);
                File.WriteAllText(RepairStampPath, whenUtc.ToString("o", CultureInfo.InvariantCulture));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not write the secure channel repair stamp");
            }
        }

        private void BuildSummary(IdentityData data)
        {
            data.Summary.TotalUsers = data.Users.Count;
            data.Summary.AdminUsers = data.Users.Count(u => u.IsAdmin);
            data.Summary.DisabledUsers = data.Users.Count(u => u.IsDisabled);
            data.Summary.CurrentlyLoggedIn = data.LoggedInUsers.Count;
            
            // Count local vs domain/Entra ID users
            data.Summary.LocalUsers = data.Users.Count(u => u.IsLocal);
            data.Summary.DomainUsers = data.Users.Count(u => !u.IsLocal);

            // Determine domain status
            if (data.DirectoryServices.ActiveDirectory.IsDomainJoined == true &&
                data.DirectoryServices.EntraId.IsEntraJoined)
            {
                data.Summary.DomainStatus = "Hybrid";
            }
            else if (data.DirectoryServices.ActiveDirectory.IsDomainJoined == true)
            {
                data.Summary.DomainStatus = "Domain";
            }
            else if (data.DirectoryServices.EntraId.IsEntraJoined)
            {
                data.Summary.DomainStatus = "EntraID";
            }
            else
            {
                data.Summary.DomainStatus = "Standard";
            }
        }

        #region Windows Hello Processing

        private async Task ProcessWindowsHelloInfo(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, IdentityData data)
        {
            _logger.LogDebug("Processing Windows Hello information");
            
            var helloInfo = data.WindowsHello;
            
            // Process Windows Hello events first to get accurate PIN/biometric status
            await ProcessWindowsHelloEvents(osqueryResults, helloInfo);
            
            // Determine type AFTER processing events - prioritize actual events over registry detection
            var helloType = DetermineWindowsHelloTypeFromEvents(helloInfo, osqueryResults);
            _logger.LogInformation("Detected Windows Hello type: {HelloType}", helloType);
            
            // Process credential providers based on events and registry data
            ProcessCredentialProviders(osqueryResults, helloInfo, helloType);
            
            // Process biometric service
            ProcessBiometricService(osqueryResults, helloInfo);
            
            // Process policies (different queries based on type)
            ProcessWindowsHelloPolicies(osqueryResults, helloInfo, helloType);
            
            // Set overall status based on what we found
            SetWindowsHelloOverallStatus(helloInfo, helloType);
            
            _logger.LogInformation("Windows Hello processed - Type: {Type}, Status: {Status}, PIN: {Pin}, Face: {Face}, Fingerprint: {Fingerprint}", 
                helloType,
                helloInfo.StatusDisplay,
                helloInfo.CredentialProviders.PinEnabled,
                helloInfo.CredentialProviders.FaceRecognitionEnabled,
                helloInfo.CredentialProviders.FingerprintEnabled);
        }

        private string DetermineWindowsHelloTypeFromEvents(WindowsHelloInfo helloInfo, Dictionary<string, List<Dictionary<string, object>>> osqueryResults)
        {
            // First check the already processed events (most reliable)
            if (helloInfo.HelloEvents?.Any() == true)
            {
                foreach (var helloEvent in helloInfo.HelloEvents)
                {
                    if (helloEvent.Source.Contains("HelloForBusiness", StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.LogDebug("Found Hello for Business in processed events, assuming Business type");
                        return "Business";
                    }
                }
            }
            
            // Fall back to the original registry-based detection
            return DetermineWindowsHelloType(osqueryResults);
        }

        private string DetermineWindowsHelloType(Dictionary<string, List<Dictionary<string, object>>> osqueryResults)
        {
            // First check events to determine type (this is very reliable)
            if (osqueryResults.TryGetValue("windows_hello_events", out var events))
            {
                foreach (var eventEntry in events)
                {
                    var source = GetStringValue(eventEntry, "source");
                    if (source.Contains("HelloForBusiness", StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.LogDebug("Found Hello for Business events, assuming Business type");
                        return "Business";
                    }
                }
            }
            
            // Additional fallback: check hello_authentication_events for business events
            if (osqueryResults.TryGetValue("hello_authentication_events", out var helloEvents))
            {
                foreach (var eventEntry in helloEvents)
                {
                    var source = GetStringValue(eventEntry, "source");
                    if (source.Contains("HelloForBusiness", StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.LogDebug("Found Hello for Business authentication events, assuming Business type");
                        return "Business";
                    }
                }
            }
            
            // Check if we have explicit Windows Hello for Business registry entries
            if (osqueryResults.TryGetValue("windows_hello_business_detection", out var businessDetection) && businessDetection.Any())
            {
                _logger.LogDebug("Found Windows Hello for Business detection data with {Count} entries", businessDetection.Count);
                return "Business";
            }
            
            // Check for Windows Hello for Business first (enterprise) in the type detection
            if (osqueryResults.TryGetValue("windows_hello_type_detection", out var typeDetection))
            {
                foreach (var entry in typeDetection)
                {
                    var path = GetStringValue(entry, "path");
                    var name = GetStringValue(entry, "name");
                    var value = GetStringValue(entry, "value");
                    
                    // Check for Hello for Business policies
                    if (path.Contains("PassportForWork", StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.LogDebug("Found Windows Hello for Business policy in path: {Path}", path);
                        return "Business";
                    }
                    
                    // Check for Hello for Business user configuration or NGC access
                    if (path.Contains("HelloForBusiness", StringComparison.OrdinalIgnoreCase) || 
                        path.Contains("NGCAccess", StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.LogDebug("Found Windows Hello for Business user configuration in path: {Path}", path);
                        return "Business";
                    }
                }
                
                // If we found consumer Hello configuration but no business
                if (typeDetection.Any(entry => GetStringValue(entry, "path").Contains("Hello\\Config", StringComparison.OrdinalIgnoreCase)))
                {
                    _logger.LogDebug("Found Windows Hello consumer configuration");
                    return "Consumer";
                }
            }
            
            _logger.LogDebug("Could not determine Windows Hello type, defaulting to Consumer");
            return "Consumer";
        }

        private async Task ProcessWindowsHelloEvents(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, WindowsHelloInfo helloInfo)
        {
            // Process Hello for Business authentication events
            if (osqueryResults.TryGetValue("hello_authentication_events", out var helloEvents))
            {
                _logger.LogDebug("Processing {Count} Windows Hello authentication events", helloEvents.Count);
                
                foreach (var eventEntry in helloEvents)
                {
                    var helloEvent = new WindowsHelloEvent
                    {
                        EventId = GetIntValue(eventEntry, "eventid"),
                        Source = GetStringValue(eventEntry, "source"),
                        Level = GetStringValue(eventEntry, "level"),
                        Description = GetStringValue(eventEntry, "message")
                    };

                    // Parse timestamp
                    var timestampStr = GetStringValue(eventEntry, "timestamp");
                    if (!string.IsNullOrEmpty(timestampStr) && DateTime.TryParse(timestampStr, out var eventTime))
                    {
                        helloEvent.Timestamp = eventTime;
                    }
                    else
                    {
                        helloEvent.Timestamp = DateTime.UtcNow;
                    }

                    // Determine event type based on source and event ID
                    helloEvent.EventType = GetWindowsHelloEventType(helloEvent.Source, helloEvent.EventId);
                    
                    helloInfo.HelloEvents.Add(helloEvent);
                }
                
                // Keep only the last 10 events, sorted by timestamp descending
                helloInfo.HelloEvents = helloInfo.HelloEvents
                    .OrderByDescending(e => e.Timestamp)
                    .Take(10)
                    .ToList();
                
                _logger.LogDebug("Added {Count} Windows Hello events to collection", helloInfo.HelloEvents.Count);
            }
            
            // If no events found via osquery, try PowerShell approach
            if (helloInfo.HelloEvents.Count == 0)
            {
                await CollectWindowsHelloEventsViaPowerShell(helloInfo);
            }
        }

        private void ProcessCredentialProviders(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, WindowsHelloInfo helloInfo, string helloType)
        {
            // Initialize states
            bool pinEnabled = false;
            bool faceEnabled = false;
            bool fingerprintEnabled = false;

            _logger.LogDebug("Processing credential providers for Windows Hello type: {HelloType}", helloType);

            // First, check Windows Hello events for actual PIN usage status
            if (helloInfo.HelloEvents?.Any() == true)
            {
                foreach (var helloEvent in helloInfo.HelloEvents)
                {
                    if (helloEvent.EventId == 5702 && helloEvent.Description.Contains("protector"))
                    {
                        if (helloEvent.Description.Contains("PIN protector = 0x") || 
                            helloEvent.Description.Contains("PIN protector = true"))
                        {
                            pinEnabled = true;
                            _logger.LogDebug("PIN is enabled based on event data (PIN protector configured)");
                        }
                        else if (helloEvent.Description.Contains("PIN protector = false"))
                        {
                            pinEnabled = false;
                            _logger.LogDebug("PIN is disabled based on event data (PIN protector = false)");
                        }
                        
                        if (helloEvent.Description.Contains("Bio protector = true"))
                        {
                            faceEnabled = true;
                            fingerprintEnabled = true;
                            _logger.LogDebug("Biometric authentication is enabled based on event data");
                        }
                        
                        break;
                    }
                }
            }

            // Use type-specific queries to check for registry containers (as fallback if no events)
            if (!pinEnabled && helloInfo.HelloEvents?.Count == 0)
            {
                string pinQueryName = helloType == "Business" ? "windows_hello_business_pin" : "windows_hello_consumer_pin";
                
                if (osqueryResults.TryGetValue(pinQueryName, out var pinContainers) && pinContainers.Any())
                {
                    pinEnabled = true;
                    _logger.LogDebug("Found Windows Hello {Type} PIN containers in registry", helloType);
                }
            }

            // Add providers based on what was detected
            if (pinEnabled)
            {
                helloInfo.CredentialProviders.Providers.Add(new CredentialProvider
                {
                    Id = "{CB82EA12-9F71-446D-89E1-8D0924E1256E}",
                    Name = "Windows Hello PIN",
                    Type = "PIN",
                    IsEnabled = true,
                    Version = "Event-based detection"
                });
            }

            if (faceEnabled)
            {
                helloInfo.CredentialProviders.Providers.Add(new CredentialProvider
                {
                    Id = "{D6886603-9D2F-4EB2-B667-1971041FA96B}",
                    Name = "Windows Hello Face",
                    Type = "Face",
                    IsEnabled = true,
                    Version = "Event-based detection"
                });
            }

            if (fingerprintEnabled)
            {
                helloInfo.CredentialProviders.Providers.Add(new CredentialProvider
                {
                    Id = "{BEC09223-B018-416D-A0AC-523971B639F5}",
                    Name = "Windows Hello Fingerprint",
                    Type = "Fingerprint",
                    IsEnabled = true,
                    Version = "Event-based detection"
                });
            }

            // Set the boolean flags
            helloInfo.CredentialProviders.PinEnabled = pinEnabled;
            helloInfo.CredentialProviders.FaceRecognitionEnabled = faceEnabled;
            helloInfo.CredentialProviders.FingerprintEnabled = fingerprintEnabled;

            _logger.LogDebug("Windows Hello providers detected - PIN: {Pin}, Face: {Face}, Fingerprint: {Fingerprint}", 
                pinEnabled, faceEnabled, fingerprintEnabled);
        }

        private void ProcessBiometricService(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, WindowsHelloInfo helloInfo)
        {
            if (osqueryResults.TryGetValue("biometric_service_status", out var serviceStatus))
            {
                var biometricService = serviceStatus.FirstOrDefault();
                if (biometricService != null)
                {
                    var status = GetStringValue(biometricService, "status");
                    var startType = GetStringValue(biometricService, "start_type");
                    
                    helloInfo.BiometricService.IsServiceRunning = status.Equals("RUNNING", StringComparison.OrdinalIgnoreCase);
                    helloInfo.BiometricService.ServiceStatus = $"{status} ({startType})";
                    
                    _logger.LogDebug("Biometric service status: {Status}, Running: {Running}", 
                        helloInfo.BiometricService.ServiceStatus, helloInfo.BiometricService.IsServiceRunning);
                }
            }
        }

        private void ProcessWindowsHelloPolicies(Dictionary<string, List<Dictionary<string, object>>> osqueryResults, WindowsHelloInfo helloInfo, string helloType)
        {
            // Process Group Policy settings
            if (osqueryResults.TryGetValue("windows_hello_group_policies", out var policies))
            {
                _logger.LogDebug("Processing Windows Hello Group Policy settings - found {Count} policies", policies.Count);
                
                foreach (var policy in policies)
                {
                    var path = GetStringValue(policy, "path");
                    var name = GetStringValue(policy, "name");
                    var value = GetStringValue(policy, "value");
                    
                    if (name.Contains("AllowDomainPINLogon", StringComparison.OrdinalIgnoreCase))
                    {
                        helloInfo.Policies.AllowDomainPinLogon = value == "1";
                    }
                    else if (name.Contains("EnableBioLogon", StringComparison.OrdinalIgnoreCase))
                    {
                        helloInfo.Policies.BiometricLogonEnabled = value == "1";
                    }

                    helloInfo.Policies.GroupPolicies.Add(new WindowsHelloPolicySetting
                    {
                        Path = path,
                        Name = name,
                        Value = value,
                        Type = "GroupPolicy"
                    });
                }
            }

            // Process DeviceLock policies
            if (osqueryResults.TryGetValue("windows_hello_devicelock_policies", out var deviceLockPolicies))
            {
                _logger.LogDebug("Processing Windows Hello DeviceLock policy settings - found {Count} policies", deviceLockPolicies.Count);
                
                foreach (var policy in deviceLockPolicies)
                {
                    var path = GetStringValue(policy, "path");
                    var name = GetStringValue(policy, "name");
                    var value = GetStringValue(policy, "value");
                    
                    helloInfo.Policies.GroupPolicies.Add(new WindowsHelloPolicySetting
                    {
                        Path = path,
                        Name = name,
                        Value = value,
                        Type = "DeviceLockPolicy"
                    });
                    
                    if (name.Contains("AllowDomainPINLogon", StringComparison.OrdinalIgnoreCase))
                    {
                        helloInfo.Policies.AllowDomainPinLogon = value == "1";
                    }
                    else if (name.Contains("EnableBioLogon", StringComparison.OrdinalIgnoreCase) ||
                             name.Contains("Biometric", StringComparison.OrdinalIgnoreCase))
                    {
                        helloInfo.Policies.BiometricLogonEnabled = value == "1";
                    }
                }
            }

            // Process Windows Hello for Business/Passport policies
            if (osqueryResults.TryGetValue("windows_hello_passport_policies", out var passportPolicies))
            {
                _logger.LogDebug("Processing Windows Hello for Business policy settings - found {Count} policies", passportPolicies.Count);
                
                foreach (var policy in passportPolicies)
                {
                    var path = GetStringValue(policy, "path");
                    var name = GetStringValue(policy, "name");
                    var value = GetStringValue(policy, "value");
                    
                    helloInfo.Policies.PassportPolicies.Add(new WindowsHelloPolicySetting
                    {
                        Path = path,
                        Name = name,
                        Value = value,
                        Type = "PassportPolicy"
                    });
                    
                    if (name.Equals("Enabled", StringComparison.OrdinalIgnoreCase) && value == "1")
                    {
                        helloInfo.Policies.BiometricLogonEnabled = true;
                    }
                    else if (name.Equals("UseBiometrics", StringComparison.OrdinalIgnoreCase) && value == "1")
                    {
                        helloInfo.Policies.BiometricLogonEnabled = true;
                    }
                    else if (name.Equals("UsePassportForWork", StringComparison.OrdinalIgnoreCase) && value == "1")
                    {
                        helloInfo.Policies.AllowDomainPinLogon = true;
                    }
                }
            }

            // If no explicit policies found, infer from enabled features
            if (helloInfo.Policies.GroupPolicies.Count == 0 && helloInfo.Policies.PassportPolicies.Count == 0)
            {
                if (helloInfo.CredentialProviders.PinEnabled)
                {
                    helloInfo.Policies.AllowDomainPinLogon = true;
                }
                
                if (helloInfo.CredentialProviders.FaceRecognitionEnabled || helloInfo.CredentialProviders.FingerprintEnabled)
                {
                    helloInfo.Policies.BiometricLogonEnabled = true;
                }
            }
        }

        private async Task CollectWindowsHelloEventsViaPowerShell(WindowsHelloInfo helloInfo)
        {
            try
            {
                _logger.LogDebug("Attempting to collect Windows Hello for Business events via PowerShell");

                var helloEventsCommand = @"
try {
    # Get Windows Hello for Business events from the last 7 days
    $events = Get-WinEvent -FilterHashtable @{
        LogName='Microsoft-Windows-HelloForBusiness/Operational'
        StartTime=(Get-Date).AddDays(-7)
    } -MaxEvents 10 -ErrorAction SilentlyContinue | Sort-Object TimeCreated -Descending

    $eventResults = @()
    foreach ($event in $events) {
        $eventResults += @{
            EventId = $event.Id
            TimeCreated = $event.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss.fffK')
            LevelDisplayName = $event.LevelDisplayName
            Message = $event.Message
            Source = $event.ProviderName
        }
    }
    
    $eventResults | ConvertTo-Json -Depth 3
} catch {
    @() | ConvertTo-Json
}";

                var helloEventsOutput = await _wmiHelperService.ExecutePowerShellCommandAsync(helloEventsCommand);
                if (!string.IsNullOrEmpty(helloEventsOutput) && helloEventsOutput.Trim() != "[]")
                {
                    var helloEventsData = ReportMate.WindowsClient.Services.PowerShellJson.ParseObjectList(helloEventsOutput);

                    if (helloEventsData != null && helloEventsData.Count > 0)
                    {
                        _logger.LogDebug("Found {Count} Windows Hello for Business events via PowerShell", helloEventsData.Count);

                        foreach (var eventData in helloEventsData)
                        {
                            var helloEvent = new WindowsHelloEvent
                            {
                                EventId = GetIntValue(eventData, "EventId"),
                                Source = GetStringValue(eventData, "Source"),
                                Level = GetStringValue(eventData, "LevelDisplayName"),
                                Description = GetStringValue(eventData, "Message"),
                                EventType = "HelloForBusiness"
                            };

                            var timeCreatedStr = GetStringValue(eventData, "TimeCreated");
                            if (!string.IsNullOrEmpty(timeCreatedStr) && DateTime.TryParse(timeCreatedStr, out var eventTime))
                            {
                                helloEvent.Timestamp = eventTime;
                            }
                            else
                            {
                                helloEvent.Timestamp = DateTime.UtcNow;
                            }

                            helloInfo.HelloEvents.Add(helloEvent);
                        }

                        helloInfo.HelloEvents = helloInfo.HelloEvents
                            .OrderByDescending(e => e.Timestamp)
                            .Take(10)
                            .ToList();

                        _logger.LogDebug("Successfully added {Count} Windows Hello for Business events", helloInfo.HelloEvents.Count);
                    }
                }
                else
                {
                    _logger.LogDebug("No Windows Hello for Business events found via PowerShell");
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to collect Windows Hello for Business events via PowerShell");
            }
        }

        private void SetWindowsHelloOverallStatus(WindowsHelloInfo helloInfo, string helloType)
        {
            var enabledFeatures = new List<string>();
            
            if (helloInfo.CredentialProviders.FaceRecognitionEnabled)
                enabledFeatures.Add("Face");
            if (helloInfo.CredentialProviders.PinEnabled)
                enabledFeatures.Add("PIN");
            if (helloInfo.CredentialProviders.FingerprintEnabled)
                enabledFeatures.Add("Fingerprint");
            if (helloInfo.CredentialProviders.SmartCardEnabled)
                enabledFeatures.Add("SmartCard");
            
            if (enabledFeatures.Count == 0)
            {
                helloInfo.StatusDisplay = "Disabled";
            }
            else
            {
                var featuresText = string.Join(", ", enabledFeatures);
                var typeText = helloType == "Business" ? "[Business]" : "[Consumer]";
                helloInfo.StatusDisplay = $"Enabled ({featuresText}) {typeText} - Configured";
            }
        }

        private string GetWindowsHelloEventType(string source, int eventId)
        {
            if (source.Contains("HelloForBusiness", StringComparison.OrdinalIgnoreCase))
            {
                return eventId switch
                {
                    5205 => "HelloForBusiness",
                    5702 => "HelloForBusiness", 
                    5706 => "Authentication",
                    5707 => "Authentication",
                    5708 => "Authentication",
                    _ => "HelloForBusiness"
                };
            }
            else if (source.Contains("Biometrics", StringComparison.OrdinalIgnoreCase))
            {
                return "Biometric";
            }
            else if (source.Contains("WebAuthN", StringComparison.OrdinalIgnoreCase))
            {
                return "WebAuthN";
            }
            
            return "Authentication";
        }

        #endregion

        #region Helper Methods

        // Use base class GetStringValue method
        // private new string GetStringValue(Dictionary<string, object> dict, string key) - removed, use inherited

        private new int GetIntValue(Dictionary<string, object> dict, string key)
        {
            if (dict.TryGetValue(key, out var value))
            {
                if (value is int intValue) return intValue;
                if (value is long longValue) return (int)longValue;
                if (value is double doubleValue) return (int)doubleValue;
                if (value is System.Text.Json.JsonElement jsonElement)
                {
                    if (jsonElement.ValueKind == System.Text.Json.JsonValueKind.Number && jsonElement.TryGetInt32(out var jsonInt))
                        return jsonInt;
                }
                if (int.TryParse(value?.ToString(), out var parsed)) return parsed;
            }
            return 0;
        }

        // ====== Sign-in / access posture (moved from the Security module) ======

        /// <summary>
        /// User Account Control configuration and computed prompt level.
        /// </summary>
        private async Task ProcessUacSettings(IdentityData data)
        {
            try
            {
                // Always emit a JSON object (with null fields on failure) so parsing
                // stays reliable even when the policy key is missing or unreadable.
                const string script = @"
$lua = $null; $cpb = $null; $psd = $null; $level = $null
try {
    $p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
    if ($null -ne $p.EnableLUA) { $lua = [int]$p.EnableLUA }
    if ($null -ne $p.ConsentPromptBehaviorAdmin) { $cpb = [int]$p.ConsentPromptBehaviorAdmin }
    if ($null -ne $p.PromptOnSecureDesktop) { $psd = [int]$p.PromptOnSecureDesktop }
} catch {}
if ($null -ne $lua) {
    $level = if ($lua -eq 0) {'Disabled'} `
             elseif ($cpb -eq 0) {'NeverNotify'} `
             elseif ($cpb -eq 2 -and $psd -eq 1) {'AlwaysNotify'} `
             elseif ($cpb -eq 5 -and $psd -eq 1) {'NotifyChangesSecure'} `
             elseif ($cpb -eq 5 -and $psd -eq 0) {'NotifyChangesNoDim'} `
             else {'Custom'}
}
@{ enableLua = $lua; consentPromptBehaviorAdmin = $cpb; promptOnSecureDesktop = $psd; level = $level } | ConvertTo-Json -Compress
";
                var result = await _wmiHelperService.ExecutePowerShellCommandAsync(script);
                if (string.IsNullOrWhiteSpace(result)) return;
                using var doc = JsonDocument.Parse(result);
                var r = doc.RootElement;
                data.Uac.EnableLua = r.TryGetProperty("enableLua", out var lua) && lua.TryGetInt32(out var luai) ? luai != 0 : (bool?)null;
                data.Uac.ConsentPromptBehaviorAdmin = ParseNullableInt(r, "consentPromptBehaviorAdmin");
                data.Uac.PromptOnSecureDesktop = ParseNullableInt(r, "promptOnSecureDesktop");
                data.Uac.Level = GetJsonStringValue(r, "level");
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "UAC settings collection failed");
            }
        }

        /// <summary>
        /// Windows LAPS / legacy LAPS configuration state, and which policy root it comes from.
        /// Windows LAPS reads its policy from the first root that sets BackupDirectory, in
        /// this order: the LAPS CSP (MDM), Windows LAPS Group Policy, local configuration.
        /// Legacy Microsoft LAPS has its own Group Policy key and client-side extension.
        /// </summary>
        private async Task ProcessLapsState(IdentityData data)
        {
            try
            {
                const string script = @"
function Read-Root($path) {
    try {
        $p = Get-ItemProperty $path -ErrorAction Stop
        if ($null -ne $p.BackupDirectory) {
            return @{ backup = [int]$p.BackupDirectory; admin = [string]$p.AdministratorAccountName }
        }
    } catch {}
    return $null
}
$source = 'none'; $backup = $null; $admin = ''
foreach ($root in @(
    @('csp',   'HKLM:\SOFTWARE\Microsoft\Policies\LAPS'),
    @('gpo',   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'),
    @('local', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'))) {
    $r = Read-Root $root[1]
    if ($r) { $source = $root[0]; $backup = $r.backup; $admin = $r.admin; break }
}
$legacyPolicy = $false
try {
    $l = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -ErrorAction Stop
    $legacyPolicy = ([int]$l.AdmPwdEnabled -eq 1)
    if ($legacyPolicy -and $source -eq 'none') { $source = 'legacyGpo'; if ($l.AdminAccountName) { $admin = [string]$l.AdminAccountName } }
} catch {}
$legacyCse = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{D76B9641-3288-4f75-942D-087DE603E3EA}'
$rotated = $null; $rotatedTo = $null
if ($backup -eq 1 -or $backup -eq 2) {
    try {
        $e = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; Id = 10018, 10020 } -MaxEvents 1 -ErrorAction Stop
        if ($e) {
            $rotated = $e.TimeCreated.ToUniversalTime().ToString('o')
            $rotatedTo = if ($e.Id -eq 10018) { 'Azure AD' } else { 'Active Directory' }
        }
    } catch {}
}
@{ source = $source; backup = $backup; admin = $admin; legacyPolicy = [bool]$legacyPolicy; legacyCse = [bool]$legacyCse; rotated = $rotated; rotatedTo = $rotatedTo } | ConvertTo-Json -Compress
";
                var result = await _wmiHelperService.ExecutePowerShellCommandAsync(script);
                if (string.IsNullOrWhiteSpace(result)) return;
                using var doc = JsonDocument.Parse(result);
                var root = doc.RootElement;
                var source = GetJsonStringValue(root, "source");
                var backup = ParseNullableInt(root, "backup");
                var legacyPolicy = ParseNullableBool(root, "legacyPolicy");
                var legacyCse = ParseNullableBool(root, "legacyCse");
                data.Laps.PolicySource = string.IsNullOrEmpty(source) ? "none" : source;
                data.Laps.WindowsLapsConfigured = backup is 1 or 2;
                data.Laps.BackupDirectory = backup switch
                {
                    1 => "Azure AD",
                    2 => "Active Directory",
                    0 => "Disabled",
                    null => legacyPolicy == true ? "Active Directory" : string.Empty,
                    _ => "Configured",
                };
                data.Laps.AdminAccountName = GetJsonStringValue(root, "admin");
                data.Laps.LegacyPolicyEnabled = legacyPolicy;
                data.Laps.LegacyClientInstalled = legacyCse;
                data.Laps.LegacyLapsInstalled = legacyPolicy == true || legacyCse == true;
                var rotated = GetJsonStringValue(root, "rotated");
                if (DateTime.TryParse(rotated, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var rotatedAt))
                {
                    data.Laps.LastPasswordRotation = DateTime.SpecifyKind(rotatedAt, DateTimeKind.Utc);
                    var rotatedTo = GetJsonStringValue(root, "rotatedTo");
                    data.Laps.LastPasswordRotationDirectory = string.IsNullOrEmpty(rotatedTo) ? null : rotatedTo;
                }
                _logger.LogInformation("LAPS: Source={Source} Windows={Win} Legacy={Legacy} Backup={Backup} LastRotation={Rotation}",
                    data.Laps.PolicySource, data.Laps.WindowsLapsConfigured, data.Laps.LegacyLapsInstalled,
                    data.Laps.BackupDirectory, data.Laps.LastPasswordRotation);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "LAPS detection failed");
            }
        }

        /// <summary>
        /// Local account password / lockout policy via "net accounts".
        /// </summary>
        private async Task ProcessPasswordPolicy(IdentityData data)
        {
            try
            {
                var result = await _wmiHelperService.ExecutePowerShellCommandAsync("& net.exe accounts 2>&1 | Out-String");
                if (string.IsNullOrWhiteSpace(result))
                {
                    data.PasswordPolicy.ErrorMessage = "net accounts returned empty";
                    return;
                }
                foreach (var rawLine in result.Replace("\r", "").Split('\n'))
                {
                    var line = rawLine.Trim();
                    if (string.IsNullOrEmpty(line)) continue;
                    // "Minimum password length:                          0"
                    var idx = line.IndexOf(':');
                    if (idx <= 0) continue;
                    var key = line.Substring(0, idx).Trim().ToLowerInvariant();
                    var val = line.Substring(idx + 1).Trim();
                    if (key.StartsWith("minimum password length")) data.PasswordPolicy.MinPasswordLength = TryParsePolicyInt(val);
                    else if (key.StartsWith("maximum password age")) data.PasswordPolicy.MaxPasswordAgeDays = TryParsePolicyInt(val);
                    else if (key.StartsWith("minimum password age")) data.PasswordPolicy.MinPasswordAgeDays = TryParsePolicyInt(val);
                    else if (key.StartsWith("length of password history")) data.PasswordPolicy.PasswordHistoryLength = TryParsePolicyInt(val);
                    else if (key.StartsWith("lockout threshold")) data.PasswordPolicy.LockoutThreshold = TryParsePolicyInt(val);
                    else if (key.StartsWith("lockout duration")) data.PasswordPolicy.LockoutDurationMinutes = TryParsePolicyInt(val);
                }
                data.PasswordPolicy.ComplexityRequired = await ReadPasswordComplexity();
                _logger.LogInformation("Password policy: minLen={Min} maxAge={Age} lockout={Lock} complexity={Complexity}",
                    data.PasswordPolicy.MinPasswordLength, data.PasswordPolicy.MaxPasswordAgeDays, data.PasswordPolicy.LockoutThreshold,
                    data.PasswordPolicy.ComplexityRequired);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Password policy collection failed");
                data.PasswordPolicy.ErrorMessage = ex.Message;
            }
        }

        /// <summary>
        /// "Password must meet complexity requirements", which net accounts does not print.
        /// Read from the effective local security policy (secedit), which includes any
        /// domain policy applied to the device. Null when it cannot be read.
        /// </summary>
        private async Task<bool?> ReadPasswordComplexity()
        {
            try
            {
                const string script = @"
$f = [IO.Path]::GetTempFileName()
try {
    secedit.exe /export /cfg $f /areas SECURITYPOLICY /quiet | Out-Null
    $m = Select-String -Path $f -Pattern '^\s*PasswordComplexity\s*=\s*(\d+)' | Select-Object -First 1
    if ($m) { $m.Matches[0].Groups[1].Value }
} finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
";
                var result = (await _wmiHelperService.ExecutePowerShellCommandAsync(script))?.Trim();
                return result switch
                {
                    "1" => true,
                    "0" => false,
                    _ => null,
                };
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Password complexity read failed");
                return null;
            }
        }

        /// <summary>
        /// TPM ownership / readiness via Get-Tpm.
        /// </summary>
        private async Task ProcessTpmOwnership(IdentityData data)
        {
            try
            {
                const string script =
                    "$t = Get-Tpm -ErrorAction Stop; " +
                    "@{ owned=[bool]$t.TpmOwned; ready=[bool]$t.TpmReady; autoProv=[bool]$t.AutoProvisioning; mfgIdTxt=[string]$t.ManufacturerIdTxt; managedAuth=[string]$t.ManagedAuthLevel } | ConvertTo-Json -Compress";
                var result = await _wmiHelperService.ExecutePowerShellCommandAsync(script);
                if (string.IsNullOrWhiteSpace(result)) return;
                using var doc = JsonDocument.Parse(result);
                var r = doc.RootElement;
                data.TpmOwnership.IsOwned = ParseNullableBool(r, "owned");
                data.TpmOwnership.IsReady = ParseNullableBool(r, "ready");
                data.TpmOwnership.AutoProvisioning = ParseNullableBool(r, "autoProv");
                data.TpmOwnership.ManufacturerIdTxt = GetJsonStringValue(r, "mfgIdTxt");
                data.TpmOwnership.ManagedAuthLevel = GetJsonStringValue(r, "managedAuth");
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Get-Tpm collection failed");
            }
        }

        /// <summary>
        /// Automatic logon presence (Winlogon). The DefaultPassword value is never read.
        /// </summary>
        private void ProcessAutoLoginPresence(IdentityData data)
        {
            try
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", writable: false);
                if (key == null) return;
                var autoAdmin = key.GetValue("AutoAdminLogon") as string;
                data.AutoLogin.AutoAdminLogon = autoAdmin == "1";
                var defaultUser = key.GetValue("DefaultUserName") as string;
                data.AutoLogin.HasDefaultUserName = !string.IsNullOrEmpty(defaultUser);
                data.AutoLogin.DefaultUserName = defaultUser ?? string.Empty;
                var defaultDomain = key.GetValue("DefaultDomainName") as string;
                data.AutoLogin.HasDefaultDomainName = !string.IsNullOrEmpty(defaultDomain);
                // PRESENCE ONLY — never read the value.
                var allNames = key.GetValueNames();
                data.AutoLogin.HasDefaultPassword = allNames.Any(n => string.Equals(n, "DefaultPassword", StringComparison.OrdinalIgnoreCase));
                if (data.AutoLogin.HasDefaultPassword)
                {
                    _logger.LogWarning("Auto-login DefaultPassword value is present in registry (potential credential exposure)");
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Auto-login registry inspection failed");
            }
        }

        private static bool? ParseNullableBool(JsonElement parent, string name)
        {
            if (!parent.TryGetProperty(name, out var v)) return null;
            return v.ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Number => v.TryGetInt32(out var n) ? n != 0 : (bool?)null,
                JsonValueKind.String => ParseBoolToken(v.GetString()),
                _ => null,
            };
        }

        private static bool? ParseBoolToken(string? s)
        {
            if (bool.TryParse(s, out var b)) return b;
            if (s == "1") return true;
            if (s == "0") return false;
            return null;
        }

        private static int? ParseNullableInt(JsonElement parent, string name)
            => parent.TryGetProperty(name, out var v) && v.TryGetInt32(out var n) ? n : (int?)null;

        private static int? TryParsePolicyInt(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return null;
            // strip trailing words ("0 days") and try parse
            var token = s.Split(' ', '\t').FirstOrDefault() ?? string.Empty;
            return int.TryParse(token, out var n) ? n : (int?)null;
        }

        private string GetJsonStringValue(JsonElement element, string propertyName)
        {
            if (element.TryGetProperty(propertyName, out var prop))
            {
                if (prop.ValueKind == JsonValueKind.String)
                    return StripNul(prop.GetString());
                if (prop.ValueKind == JsonValueKind.Number)
                    return prop.GetRawText();
            }
            return string.Empty;
        }

        /// <summary>
        /// Remove NUL characters from a value read out of a PowerShell result.
        /// </summary>
        /// <remarks>
        /// Some Windows APIs return fixed-width character fields padded with
        /// NUL rather than trimmed strings: Get-Tpm reports ManufacturerIdTxt
        /// as a 4-byte field, so Infineon arrives as "IFX" plus a NUL and
        /// Nuvoton as "NTC" plus a NUL. That character cannot be stored in the
        /// server's JSON column, and because one bad value fails the write for
        /// the whole module, it silently cost 171 machines a month of identity
        /// data while their check-ins kept returning success. The padding
        /// carries no meaning, so dropping it loses nothing.
        /// </remarks>
        internal static string StripNul(string? value)
        {
            if (string.IsNullOrEmpty(value))
                return string.Empty;
            return value.IndexOf('\0') < 0 ? value : value.Replace("\0", string.Empty);
        }

        private bool GetJsonBoolValue(JsonElement element, string propertyName)
        {
            if (element.TryGetProperty(propertyName, out var prop))
            {
                if (prop.ValueKind == JsonValueKind.True) return true;
                if (prop.ValueKind == JsonValueKind.False) return false;
            }
            return false;
        }

        private int GetJsonIntValue(JsonElement element, string propertyName)
        {
            if (element.TryGetProperty(propertyName, out var prop))
            {
                if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out var value))
                    return value;
            }
            return 0;
        }

        private double GetJsonDoubleValue(JsonElement element, string propertyName)
        {
            if (element.TryGetProperty(propertyName, out var prop))
            {
                if (prop.ValueKind == JsonValueKind.Number && prop.TryGetDouble(out var value))
                    return value;
            }
            return 0.0;
        }

        #endregion

        #region dsregcmd Parsing Helpers

        private string ExtractDsregSection(string dsregOutput, string sectionName)
        {
            var lines = dsregOutput.Split('\n');
            var inSection = false;
            var sectionLines = new List<string>();

            foreach (var line in lines)
            {
                if (line.Contains($"| {sectionName}"))
                {
                    inSection = true;
                    continue;
                }

                if (inSection)
                {
                    if (line.Trim().StartsWith("|") && line.Contains("---"))
                        break;
                    sectionLines.Add(line);
                }
            }

            return string.Join('\n', sectionLines);
        }

        private bool ParseDsregBool(string section, string key)
        {
            foreach (var line in section.Split('\n'))
            {
                var trimmed = line.Trim();
                if (trimmed.Contains($"{key} :") ||
                    trimmed.Replace(" ", "").Contains($"{key.Replace(" ", "")}:"))
                {
                    return trimmed.ToLowerInvariant().Contains("yes") || trimmed.ToLowerInvariant().Contains("true");
                }
            }
            return false;
        }

        private string ParseDsregString(string section, string key)
        {
            foreach (var line in section.Split('\n'))
            {
                var trimmed = line.Trim();
                if (trimmed.Contains($"{key} :") ||
                    trimmed.Replace(" ", "").Contains($"{key.Replace(" ", "")}:"))
                {
                    var colonIndex = trimmed.IndexOf(':');
                    if (colonIndex > 0 && colonIndex < trimmed.Length - 1)
                        return trimmed.Substring(colonIndex + 1).Trim();
                }
            }
            return string.Empty;
        }

        #endregion

        // The first '[' or '{', whichever comes first. A lone record is a '{'
        // object whose array fields hold a '[' that must not be taken for the start.
        internal static int FindJsonStart(string text)
        {
            var arrayStart = text.IndexOf('[');
            var objectStart = text.IndexOf('{');
            if (arrayStart < 0) return objectStart;
            if (objectStart < 0) return arrayStart;
            return Math.Min(arrayStart, objectStart);
        }
    }
}

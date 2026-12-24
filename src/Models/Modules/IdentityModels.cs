#nullable enable
using System;
using System.Collections.Generic;

namespace ReportMate.WindowsClient.Models.Modules
{
    /// <summary>
    /// Identity module data - User accounts, groups, and identity management
    /// Matches Mac client's IdentityModuleProcessor structure
    /// </summary>
    public class IdentityData : BaseModuleData
    {
        public List<UserAccount> Users { get; set; } = new();
        public List<GroupInfo> Groups { get; set; } = new();
        public List<LoggedInUser> LoggedInUsers { get; set; } = new();
        public List<LoginHistoryEntry> LoginHistory { get; set; } = new();
        public List<SessionHistoryEntry> SessionHistory { get; set; } = new();
        public DirectoryServicesInfo DirectoryServices { get; set; } = new();
        public SsoState SsoState { get; set; } = new();
        // SSO State as the signed-in user sees it. SsoState above is read as SYSTEM,
        // which has no primary refresh token, so it reports no PRT on every device.
        public UserSsoState UserSsoState { get; set; } = new();
        public DomainTrust DomainTrust { get; set; } = new();
        public WindowsHelloInfo WindowsHello { get; set; } = new();
        // Sign-in / access posture. These were previously collected by the Security
        // module; consolidated here so all identity signals live in one place.
        public UacInfo Uac { get; set; } = new();
        public LapsInfo Laps { get; set; } = new();
        public PasswordPolicyInfo PasswordPolicy { get; set; } = new();
        public TpmOwnershipInfo TpmOwnership { get; set; } = new();
        public AutoLoginInfo AutoLogin { get; set; } = new();
        public IdentitySummary Summary { get; set; } = new();
        public SessionSummary SessionSummary { get; set; } = new();
    }

    /// <summary>
    /// User Account Control configuration (HKLM Policies\System).
    /// </summary>
    public class UacInfo
    {
        public bool? EnableLua { get; set; }
        public int? ConsentPromptBehaviorAdmin { get; set; }
        public int? PromptOnSecureDesktop { get; set; }
        // Computed level: "AlwaysNotify" / "NotifyChangesSecure" / "NotifyChangesNoDim" / "NeverNotify" / "Disabled" / "Custom"
        public string Level { get; set; } = string.Empty;
    }

    /// <summary>
    /// Local Administrator Password Solution (Windows LAPS or legacy LAPS).
    /// </summary>
    public class LapsInfo
    {
        public bool WindowsLapsConfigured { get; set; } // Windows LAPS backs up a password (any policy root)
        public bool LegacyLapsInstalled { get; set; }   // Legacy Microsoft LAPS: policy enabled or client extension installed
        public string BackupDirectory { get; set; } = string.Empty; // "Active Directory" / "Azure AD" / "Disabled" / ""
        public string AdminAccountName { get; set; } = string.Empty;
        // Where the policy in force comes from: "csp" (MDM), "gpo" (Windows LAPS Group
        // Policy), "local" (local configuration), "legacyGpo" (legacy AdmPwd policy), or "none".
        public string PolicySource { get; set; } = string.Empty;
        public bool? LegacyPolicyEnabled { get; set; }
        public bool? LegacyClientInstalled { get; set; }
        // Last successful Windows LAPS password backup, from the LAPS event log.
        public DateTime? LastPasswordRotation { get; set; }
        public string? LastPasswordRotationDirectory { get; set; }
    }

    /// <summary>
    /// Entra and Kerberos SSO state for the signed-in user (dsregcmd /status, "SSO State"),
    /// collected in that user's logon session.
    /// </summary>
    public class UserSsoState
    {
        // "collected", "notAvailable" (no user signed in) or "failed"
        public string Status { get; set; } = "failed";
        public string? Reason { get; set; }
        // Account the state was collected for, as DOMAIN\user
        public string? UserName { get; set; }
        public uint? SessionId { get; set; }
        // "userSession" when run as the session user from SYSTEM, "currentProcess" when the
        // runner itself was started by that user.
        public string? Context { get; set; }
        public DateTime? CollectedAt { get; set; }
        public bool? EntraPrt { get; set; }
        public DateTime? EntraPrtUpdateTime { get; set; }
        public DateTime? EntraPrtExpiryTime { get; set; }
        public string? EntraPrtAuthority { get; set; }
        public bool? EnterprisePrt { get; set; }
        public bool? CloudTgt { get; set; }
        public bool? OnPremTgt { get; set; }
    }

    /// <summary>
    /// Local account password / lockout policy (net accounts).
    /// </summary>
    public class PasswordPolicyInfo
    {
        public int? MinPasswordLength { get; set; }
        public int? MaxPasswordAgeDays { get; set; }
        public int? MinPasswordAgeDays { get; set; }
        public int? PasswordHistoryLength { get; set; }
        public int? LockoutThreshold { get; set; }
        public int? LockoutDurationMinutes { get; set; }
        public bool? ComplexityRequired { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// TPM ownership / readiness (Get-Tpm). Distinct from the hardware TPM
    /// presence collected by the Security module's TpmInfo.
    /// </summary>
    public class TpmOwnershipInfo
    {
        public bool? IsOwned { get; set; }
        public bool? IsReady { get; set; }
        public bool? AutoProvisioning { get; set; }
        public string ManufacturerIdTxt { get; set; } = string.Empty;
        public string ManagedAuthLevel { get; set; } = string.Empty;
    }

    /// <summary>
    /// Automatic logon presence (Winlogon). The DefaultPassword value is NEVER
    /// read or transmitted — only its presence is reported.
    /// </summary>
    public class AutoLoginInfo
    {
        public bool AutoAdminLogon { get; set; }   // value "1" present
        public bool HasDefaultUserName { get; set; }
        public bool HasDefaultPassword { get; set; } // PRESENCE ONLY — never the value
        public bool HasDefaultDomainName { get; set; }
        public string DefaultUserName { get; set; } = string.Empty; // safe to surface; password never is
    }

    /// <summary>
    /// Local user account information
    /// </summary>
    public class UserAccount
    {
        public string Username { get; set; } = string.Empty;
        public string FullName { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public string Sid { get; set; } = string.Empty;
        public string HomeDirectory { get; set; } = string.Empty;
        
        // Additional fields from osquery
        public int Uid { get; set; }
        public int Gid { get; set; }
        public string Shell { get; set; } = string.Empty;
        public string Uuid { get; set; } = string.Empty;
        public string AccountType { get; set; } = string.Empty; // Local, Domain, Microsoft
        
        /// <summary>
        /// True if user is a member of the Administrators group
        /// </summary>
        public bool IsAdmin { get; set; }
        
        /// <summary>
        /// True if the account is disabled
        /// </summary>
        public bool IsDisabled { get; set; }
        
        /// <summary>
        /// True if this is a local account (not domain)
        /// </summary>
        public bool IsLocal { get; set; } = true;
        
        /// <summary>
        /// True if password never expires
        /// </summary>
        public bool PasswordNeverExpires { get; set; }
        
        /// <summary>
        /// True if user cannot change password
        /// </summary>
        public bool UserCannotChangePassword { get; set; }
        
        /// <summary>
        /// True if password is required
        /// </summary>
        public bool PasswordRequired { get; set; }
        
        /// <summary>
        /// True if account is locked out
        /// </summary>
        public bool IsLockout { get; set; }
        
        /// <summary>
        /// Last logon timestamp
        /// </summary>
        public DateTime? LastLogon { get; set; }
        
        /// <summary>
        /// Account creation timestamp (if available)
        /// </summary>
        public DateTime? CreatedAt { get; set; }
        
        /// <summary>
        /// Password last set timestamp
        /// </summary>
        public DateTime? PasswordLastSet { get; set; }
        
        /// <summary>
        /// Account expiration date
        /// </summary>
        public DateTime? AccountExpires { get; set; }
        
        /// <summary>
        /// Last failed login attempt
        /// </summary>
        public DateTime? LastFailedLogin { get; set; }
        
        /// <summary>
        /// Failed login count
        /// </summary>
        public int FailedLoginCount { get; set; }
        
        /// <summary>
        /// Group memberships for this user
        /// </summary>
        public List<string> GroupMemberships { get; set; } = new();
        
        /// <summary>
        /// User Principal Name (for domain accounts or Entra ID)
        /// </summary>
        public string UserPrincipalName { get; set; } = string.Empty;
    }

    /// <summary>
    /// Local group information
    /// </summary>
    public class GroupInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public string Sid { get; set; } = string.Empty;
        public int Gid { get; set; }
        public string Comment { get; set; } = string.Empty;
        public string GroupType { get; set; } = string.Empty; // Local, Domain
        
        /// <summary>
        /// Members of this group
        /// </summary>
        public List<string> Members { get; set; } = new();
        
        /// <summary>
        /// True if this is a built-in group
        /// </summary>
        public bool IsBuiltIn { get; set; }
    }

    /// <summary>
    /// Currently logged in user session
    /// </summary>
    public class LoggedInUser
    {
        public string Username { get; set; } = string.Empty;
        public string Domain { get; set; } = string.Empty;
        public string SessionType { get; set; } = string.Empty; // Console, RDP, etc.
        public string LogonType { get; set; } = string.Empty; // Interactive, RemoteInteractive, Service
        public string SessionState { get; set; } = string.Empty; // Active, Disconnected
        public DateTime? LoginTime { get; set; }
        public int SessionId { get; set; }
        public int? Pid { get; set; }
        public string Host { get; set; } = string.Empty;
        public string Tty { get; set; } = string.Empty;
        public bool IsActive { get; set; }
    }

    /// <summary>
    /// Login history entry
    /// </summary>
    public class LoginHistoryEntry
    {
        public string Username { get; set; } = string.Empty;
        public DateTime Timestamp { get; set; }
        public DateTime? LogoutTime { get; set; }
        public string Duration { get; set; } = string.Empty;
        public string EventType { get; set; } = string.Empty; // Logon, Logoff, Failed
        public int EventId { get; set; }
        public string LogonType { get; set; } = string.Empty; // Interactive, RemoteInteractive, Network, etc.
        public string Source { get; set; } = string.Empty;
        public string SourceIp { get; set; } = string.Empty;
        public bool Success { get; set; }
    }

    /// <summary>
    /// Directory services binding information (AD, Entra ID)
    /// </summary>
    public class DirectoryServicesInfo
    {
        /// <summary>
        /// Active Directory domain join status
        /// </summary>
        public ActiveDirectoryInfo ActiveDirectory { get; set; } = new();
        
        /// <summary>
        /// Entra ID (formerly Azure AD) join status
        /// </summary>
        public EntraIdInfo EntraId { get; set; } = new();
        
        /// <summary>
        /// Workgroup name (if not domain joined)
        /// </summary>
        public string Workgroup { get; set; } = string.Empty;
    }

    /// <summary>
    /// Active Directory information
    /// </summary>
    public class ActiveDirectoryInfo
    {
        /// <summary>
        /// Joined to an on-premises AD domain. True when WMI's PartOfDomain or dsregcmd's
        /// DomainJoined says so; null (omitted from the payload) when neither could answer,
        /// so a failed query is never reported as "not joined".
        /// </summary>
        public bool? IsDomainJoined { get; set; }
        public string DomainName { get; set; } = string.Empty;
        public string DomainController { get; set; } = string.Empty;
        public string OrganizationalUnit { get; set; } = string.Empty;
        public DateTime? LastPasswordSet { get; set; }
        public string DnsDomainName { get; set; } = string.Empty;
        public string ForestName { get; set; } = string.Empty;
    }

    /// <summary>
    /// Entra ID (formerly Azure AD) information
    /// </summary>
    public class EntraIdInfo
    {
        public bool IsEntraJoined { get; set; }
        public bool IsEntraRegistered { get; set; }
        public string TenantId { get; set; } = string.Empty;
        public string TenantName { get; set; } = string.Empty;
        public string DeviceId { get; set; } = string.Empty;
        public string Thumbprint { get; set; } = string.Empty;
        public string DeviceCertificateValidity { get; set; } = string.Empty;
        public string DeviceAuthStatus { get; set; } = string.Empty;
        public DateTime? JoinDate { get; set; }
    }

    /// <summary>
    /// Identity summary for dashboard display
    /// </summary>
    public class IdentitySummary
    {
        public int TotalUsers { get; set; }
        public int AdminUsers { get; set; }
        public int DisabledUsers { get; set; }
        public int LocalUsers { get; set; }
        public int DomainUsers { get; set; }
        public int CurrentlyLoggedIn { get; set; }
        public int FailedLoginsLast7Days { get; set; }
        public string DomainStatus { get; set; } = string.Empty; // Standalone, Domain, EntraID, Hybrid
    }

    /// <summary>
    /// Windows Hello authentication and biometric information
    /// </summary>
    public class WindowsHelloInfo
    {
        public CredentialProviderInfo CredentialProviders { get; set; } = new();
        public BiometricServiceInfo BiometricService { get; set; } = new();
        public WindowsHelloPolicyInfo Policies { get; set; } = new();
        public NgcKeyStorageInfo NgcKeyStorage { get; set; } = new();
        public CredentialGuardInfo CredentialGuard { get; set; } = new();
        public List<WindowsHelloEvent> HelloEvents { get; set; } = new();
        public WebAuthNInfo WebAuthN { get; set; } = new();
        
        // Computed status fields for UI display
        public string StatusDisplay { get; set; } = string.Empty; // "Enabled", "Disabled", "Partially Configured"
    }

    public class CredentialProviderInfo
    {
        public bool FaceRecognitionEnabled { get; set; }
        public bool PinEnabled { get; set; }
        public bool FingerprintEnabled { get; set; }
        public bool SmartCardEnabled { get; set; }
        public List<CredentialProvider> Providers { get; set; } = new();
    }

    public class CredentialProvider
    {
        public string Id { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Type { get; set; } = string.Empty; // Face, PIN, Fingerprint, SmartCard
        public bool IsEnabled { get; set; }
        public bool IsDisabled { get; set; }
        public string Version { get; set; } = string.Empty;
    }

    public class BiometricServiceInfo
    {
        public bool IsServiceRunning { get; set; }
        public string ServiceStatus { get; set; } = string.Empty;
        public List<BiometricDevice> Devices { get; set; } = new();
    }

    public class BiometricDevice
    {
        public string DeviceType { get; set; } = string.Empty; // Fingerprint, Face, Iris
        public string Manufacturer { get; set; } = string.Empty;
        public string Model { get; set; } = string.Empty;
        public bool IsAvailable { get; set; }
        public string Status { get; set; } = string.Empty;
    }

    public class WindowsHelloPolicyInfo
    {
        public bool AllowDomainPinLogon { get; set; }
        public bool BiometricLogonEnabled { get; set; }
        public List<WindowsHelloPolicySetting> GroupPolicies { get; set; } = new();
        public List<WindowsHelloPolicySetting> PassportPolicies { get; set; } = new();
    }

    public class WindowsHelloPolicySetting
    {
        public string Path { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
        public string Type { get; set; } = string.Empty;
    }

    public class NgcKeyStorageInfo
    {
        public bool IsConfigured { get; set; }
        public List<KeyStorageProvider> Providers { get; set; } = new();
    }

    public class KeyStorageProvider
    {
        public string Name { get; set; } = string.Empty;
        public string Type { get; set; } = string.Empty;
        public bool IsEnabled { get; set; }
        public Dictionary<string, string> Settings { get; set; } = new();
    }

    public class CredentialGuardInfo
    {
        public bool IsEnabled { get; set; }
        public bool IsConfigured { get; set; }
        public string Configuration { get; set; } = string.Empty;
        public List<CredentialGuardSetting> Settings { get; set; } = new();
    }

    public class CredentialGuardSetting
    {
        public string Name { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
    }

    public class WindowsHelloEvent
    {
        public int EventId { get; set; }
        public string Source { get; set; } = string.Empty;
        public string Level { get; set; } = string.Empty;
        public DateTime Timestamp { get; set; }
        public string EventType { get; set; } = string.Empty; // Authentication, Enrollment, Error
        public string Description { get; set; } = string.Empty;
    }

    public class WebAuthNInfo
    {
        public bool IsEnabled { get; set; }
        public bool IsConfigured { get; set; }
        public List<WebAuthNSetting> Settings { get; set; } = new();
    }

    public class WebAuthNSetting
    {
        public string Name { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
        public string Scope { get; set; } = string.Empty; // LocalMachine, CurrentUser
    }

    /// <summary>
    /// RDP/Terminal Services session history entry from TerminalServices-LocalSessionManager event log
    /// </summary>
    public class SessionHistoryEntry
    {
        public string Username { get; set; } = string.Empty;
        public DateTime Timestamp { get; set; }
        public DateTime? EndTime { get; set; }
        public string Duration { get; set; } = string.Empty;
        public double DurationMinutes { get; set; }
        public int EventId { get; set; }
        public string EventType { get; set; } = string.Empty; // Logon, Logoff, Disconnect, Reconnect
        public int SessionId { get; set; }
        public string SourceAddress { get; set; } = string.Empty;
    }

    /// <summary>
    /// Aggregated session statistics for dashboard display
    /// </summary>
    public class SessionSummary
    {
        public int TotalSessions { get; set; }
        public int UniqueUsers { get; set; }
        public double AvgSessionMinutes { get; set; }
        public double MedianSessionMinutes { get; set; }
        public DateTime? OldestSession { get; set; }
        public DateTime? NewestSession { get; set; }
        public Dictionary<string, int> SessionsByHour { get; set; } = new();
        public Dictionary<string, int> SessionsByDayOfWeek { get; set; } = new();
    }
}

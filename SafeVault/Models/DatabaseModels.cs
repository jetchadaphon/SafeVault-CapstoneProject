namespace SafeVault.Models
{
    /// <summary>
    /// Database User Model
    /// </summary>
    public class User
    {
        public int UserId { get; set; }
        public string Username { get; set; }
        public string Email { get; set; }
        public string FullName { get; set; }
        public string PasswordHash { get; set; }
        public int RoleId { get; set; }
        public bool IsActive { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime? LastLoginAt { get; set; }
        public DateTime? UpdatedAt { get; set; }
    }

    /// <summary>
    /// Database Vault Model
    /// </summary>
    public class Vault
    {
        public int VaultId { get; set; }
        public string VaultName { get; set; }
        public int OwnerId { get; set; }
        public string Description { get; set; }
        public string Status { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime? UpdatedAt { get; set; }
        public int ItemCount { get; set; }
    }

    /// <summary>
    /// Database Role Model
    /// </summary>
    public class Role
    {
        public int RoleId { get; set; }
        public string RoleName { get; set; }
        public string Description { get; set; }
        public bool IsActive { get; set; }
    }

    /// <summary>
    /// Session Token Model
    /// </summary>
    public class SessionToken
    {
        public int TokenId { get; set; }
        public int UserId { get; set; }
        public string Token { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime ExpiryAt { get; set; }
        public bool IsValid { get; set; }
        public string IpAddress { get; set; }
        public string UserAgent { get; set; }
    }

    /// <summary>
    /// Audit Log Model for tracking security events
    /// </summary>
    public class AuditLog
    {
        public int AuditId { get; set; }
        public int? UserId { get; set; }
        public string Action { get; set; }
        public string Resource { get; set; }
        public string Status { get; set; }
        public string IpAddress { get; set; }
        public string Details { get; set; }
        public DateTime CreatedAt { get; set; }
    }
}

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SqlClient;
using System.Text.RegularExpressions;
using System.Web;

namespace SafeVault.Activities.Activity3_SecurityFixes
{
    /// <summary>
    /// Activity 3: SafeVault Security Fixes
    /// 
    /// This module demonstrates the debugging and fixing of critical security vulnerabilities:
    /// 1. SQL Injection - Fixed using parameterized queries
    /// 2. Cross-Site Scripting (XSS) - Fixed using HTML encoding
    /// 
    /// Each method includes comments showing the vulnerable code and its secure replacement
    /// </summary>
    public class SafeVaultSecurityFixes
    {
        private readonly string _connectionString;

        public SafeVaultSecurityFixes(string connectionString)
        {
            _connectionString = connectionString;
        }

        // ============================================================
        // SQL INJECTION FIXES
        // ============================================================

        /// <summary>
        /// VULNERABILITY 1: SQL Injection in User Lookup
        /// 
        /// ❌ VULNERABLE CODE (Before Fix):
        /// string query = "SELECT * FROM Users WHERE Username = '" + username + "'";
        /// This allows attackers to inject SQL code, e.g.: admin' OR '1'='1
        /// 
        /// ✅ FIXED CODE (Current):
        /// Uses parameterized query to prevent SQL injection
        /// </summary>
        public List<UserData> GetUsersByUsernameSecure(string username)
        {
            var users = new List<UserData>();

            try
            {
                // Input validation and sanitization
                string sanitizedUsername = SanitizeInput(username);
                if (string.IsNullOrWhiteSpace(sanitizedUsername))
                {
                    throw new ArgumentException("Invalid username");
                }

                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    // ✅ FIX: Using parameterized query instead of string concatenation
                    string query = "SELECT UserId, Username, Email FROM Users WHERE Username LIKE @Username";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        // Parameters are always treated as data, never as executable code
                        command.Parameters.Add("@Username", SqlDbType.NVarChar, 50).Value = "%" + sanitizedUsername + "%";

                        connection.Open();
                        using (SqlDataReader reader = command.ExecuteReader())
                        {
                            while (reader.Read())
                            {
                                users.Add(new UserData
                                {
                                    UserId = (int)reader["UserId"],
                                    Username = reader["Username"].ToString(),
                                    Email = reader["Email"].ToString()
                                });
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                throw new Exception("Error retrieving users: " + ex.Message);
            }

            return users;
        }

        /// <summary>
        /// VULNERABILITY 2: SQL Injection in Login
        /// 
        /// ❌ VULNERABLE CODE:
        /// string query = "SELECT * FROM Users WHERE Username = '" + username + "' AND Password = '" + password + "'";
        /// Attackers could bypass authentication
        /// 
        /// ✅ FIXED CODE:
        /// Parameterized query with password hash verification
        /// </summary>
        public bool AuthenticateUserSecure(string username, string passwordHash)
        {
            try
            {
                string sanitizedUsername = SanitizeInput(username);
                if (string.IsNullOrWhiteSpace(sanitizedUsername) || string.IsNullOrWhiteSpace(passwordHash))
                {
                    return false;
                }

                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    // ✅ FIX: Using parameterized query - SQL injection impossible
                    string query = "SELECT COUNT(*) FROM Users WHERE Username = @Username AND PasswordHash = @PasswordHash";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        command.Parameters.Add("@Username", SqlDbType.NVarChar, 50).Value = sanitizedUsername;
                        command.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 256).Value = passwordHash;

                        connection.Open();
                        int result = (int)command.ExecuteScalar();
                        return result > 0;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// VULNERABILITY 3: SQL Injection in Dynamic Filtering
        /// 
        /// ❌ VULNERABLE CODE:
        /// string query = "SELECT * FROM Vaults WHERE Status = '" + status + "' AND Owner = '" + owner + "'";
        /// 
        /// ✅ FIXED CODE:
        /// All parameters are properly parameterized
        /// </summary>
        public List<VaultData> SearchVaultsSecure(string status, string owner)
        {
            var vaults = new List<VaultData>();

            try
            {
                string sanitizedStatus = SanitizeInput(status);
                string sanitizedOwner = SanitizeInput(owner);

                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    // ✅ FIX: Multiple parameters safely handled
                    string query = @"SELECT VaultId, VaultName, Status, Owner, CreatedAt 
                                     FROM Vaults 
                                     WHERE Status = @Status AND Owner = @Owner";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        command.Parameters.Add("@Status", SqlDbType.NVarChar, 50).Value = sanitizedStatus;
                        command.Parameters.Add("@Owner", SqlDbType.NVarChar, 100).Value = sanitizedOwner;

                        connection.Open();
                        using (SqlDataReader reader = command.ExecuteReader())
                        {
                            while (reader.Read())
                            {
                                vaults.Add(new VaultData
                                {
                                    VaultId = (int)reader["VaultId"],
                                    VaultName = reader["VaultName"].ToString(),
                                    Status = reader["Status"].ToString(),
                                    Owner = reader["Owner"].ToString(),
                                    CreatedAt = (DateTime)reader["CreatedAt"]
                                });
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                throw new Exception("Error searching vaults: " + ex.Message);
            }

            return vaults;
        }

        // ============================================================
        // XSS (CROSS-SITE SCRIPTING) FIXES
        // ============================================================

        /// <summary>
        /// VULNERABILITY 4: Reflected XSS in User Display
        /// 
        /// ❌ VULNERABLE CODE:
        /// string displayName = "<div>" + username + "</div>";  // Directly concatenates user input
        /// If username = "<script>alert('XSS')</script>"
        /// The script would execute in the browser!
        /// 
        /// ✅ FIXED CODE:
        /// HTML encoding neutralizes all special characters
        /// </summary>
        public string GetSafeUserDisplayName(string username)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(username))
                {
                    return "Unknown User";
                }

                // ✅ FIX: Using HTML encoding to prevent XSS
                string encodedUsername = HttpUtility.HtmlEncode(username);
                return $"<div class='user-display'>{encodedUsername}</div>";
            }
            catch
            {
                return "Error";
            }
        }

        /// <summary>
        /// VULNERABILITY 5: Stored XSS in Comments
        /// 
        /// ❌ VULNERABLE CODE:
        /// string query = "INSERT INTO Comments (Content) VALUES ('" + commentText + "')";
        /// Later, when displaying: Response.Write(commentRow["Content"]);
        /// Malicious scripts could be stored and executed for all users
        /// 
        /// ✅ FIXED CODE:
        /// Parameterized INSERT + HTML encoding on display
        /// </summary>
        public bool CreateCommentSecure(string commentText, int vaultId)
        {
            try
            {
                string sanitizedComment = SanitizeInput(commentText);
                if (string.IsNullOrWhiteSpace(sanitizedComment))
                {
                    return false;
                }

                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    // ✅ FIX 1: Parameterized query prevents SQL injection
                    string query = "INSERT INTO Comments (VaultId, Content, CreatedAt) VALUES (@VaultId, @Content, @CreatedAt)";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        command.Parameters.Add("@VaultId", SqlDbType.Int).Value = vaultId;
                        command.Parameters.Add("@Content", SqlDbType.NVarChar, 1000).Value = sanitizedComment;
                        command.Parameters.Add("@CreatedAt", SqlDbType.DateTime).Value = DateTime.UtcNow;

                        connection.Open();
                        int result = command.ExecuteNonQuery();
                        return result > 0;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// VULNERABILITY 6: DOM-based XSS in Search Results
        /// 
        /// ❌ VULNERABLE CODE:
        /// string searchTerm = Request.QueryString["q"];  // User input from URL
        /// Response.Write("<p>You searched for: " + searchTerm + "</p>");
        /// 
        /// ✅ FIXED CODE:
        /// HTML encode all user input before rendering
        /// </summary>
        public string GetSafeSearchResults(string searchTerm)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(searchTerm))
                {
                    return "No search term provided";
                }

                string sanitizedTerm = SanitizeInput(searchTerm);
                
                // ✅ FIX: HTML encoding prevents XSS
                string encodedTerm = HttpUtility.HtmlEncode(sanitizedTerm);
                
                return $"<div class='search-results'>Search results for: <strong>{encodedTerm}</strong></div>";
            }
            catch
            {
                return "Error processing search";
            }
        }

        /// <summary>
        /// VULNERABILITY 7: XSS in Error Messages
        /// 
        /// ❌ VULNERABLE CODE:
        /// Response.Write("Error: " + userInput);  // Error message directly displays user input
        /// 
        /// ✅ FIXED CODE:
        /// HTML encode error messages
        /// </summary>
        public string GetSafeErrorMessage(string userInput, string errorDescription)
        {
            try
            {
                string encodedInput = HttpUtility.HtmlEncode(userInput);
                string encodedError = HttpUtility.HtmlEncode(errorDescription);
                
                // ✅ FIX: Both user input and error description are encoded
                return $"<div class='error-message'>Error: {encodedError} (Input: {encodedInput})</div>";
            }
            catch
            {
                return "<div class='error-message'>An error occurred processing your request</div>";
            }
        }

        // ============================================================
        // SECURITY HELPER METHODS
        // ============================================================

        /// <summary>
        /// Sanitizes input to remove dangerous characters
        /// </summary>
        private string SanitizeInput(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
            {
                return string.Empty;
            }

            // Remove SQL keywords and special characters
            string sanitized = Regex.Replace(input, @"(--|;|/\*|\*/|DROP|DELETE|INSERT|UPDATE|SELECT|UNION|EXEC|EXECUTE)", "", RegexOptions.IgnoreCase);
            
            // Limit length
            if (sanitized.Length > 500)
            {
                sanitized = sanitized.Substring(0, 500);
            }

            return sanitized.Trim();
        }

        /// <summary>
        /// Comprehensive security validation for all inputs
        /// </summary>
        public ValidationResult ValidateInputComprehensive(string input, InputType type)
        {
            var result = new ValidationResult { IsValid = true };

            if (string.IsNullOrWhiteSpace(input))
            {
                result.IsValid = false;
                result.Message = "Input cannot be empty";
                return result;
            }

            // Type-specific validation
            switch (type)
            {
                case InputType.Email:
                    result.IsValid = Regex.IsMatch(input, @"^[^\s@]+@[^\s@]+\.[^\s@]+$");
                    result.Message = result.IsValid ? "Valid email" : "Invalid email format";
                    break;

                case InputType.Username:
                    result.IsValid = Regex.IsMatch(input, @"^[a-zA-Z0-9_]{3,50}$");
                    result.Message = result.IsValid ? "Valid username" : "Username must be 3-50 alphanumeric characters";
                    break;

                case InputType.Text:
                    result.IsValid = input.Length <= 500 && !ContainsSqlInjectionPattern(input) && !ContainsXssPattern(input);
                    result.Message = result.IsValid ? "Valid text" : "Text contains invalid characters";
                    break;
            }

            return result;
        }

        /// <summary>
        /// Checks for SQL injection patterns
        /// </summary>
        private bool ContainsSqlInjectionPattern(string input)
        {
            string[] patterns = { "--", ";", "/*", "*/", "DROP", "DELETE", "INSERT", "UPDATE", "SELECT", "UNION" };
            return patterns.Any(p => input.IndexOf(p, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        /// <summary>
        /// Checks for XSS patterns
        /// </summary>
        private bool ContainsXssPattern(string input)
        {
            return input.Contains("<") || input.Contains(">") || input.Contains("script") || input.Contains("javascript:");
        }
    }

    // ============================================================
    // DATA MODELS
    // ============================================================

    public class UserData
    {
        public int UserId { get; set; }
        public string Username { get; set; }
        public string Email { get; set; }
    }

    public class VaultData
    {
        public int VaultId { get; set; }
        public string VaultName { get; set; }
        public string Status { get; set; }
        public string Owner { get; set; }
        public DateTime CreatedAt { get; set; }
    }

    public class ValidationResult
    {
        public bool IsValid { get; set; }
        public string Message { get; set; }
    }

    public enum InputType
    {
        Email,
        Username,
        Text
    }
}

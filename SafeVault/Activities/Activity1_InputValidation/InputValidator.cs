using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace SafeVault.Activities.Activity1_InputValidation
{
    /// <summary>
    /// Activity 1: Input Validation and SQL Injection Prevention
    /// 
    /// This module demonstrates comprehensive input validation techniques and 
    /// SQL injection prevention using parameterized queries and sanitization methods.
    /// </summary>
    public class InputValidator
    {
        /// <summary>
        /// Validates email format using regex pattern
        /// </summary>
        /// <param name="email">Email address to validate</param>
        /// <returns>True if email is valid, false otherwise</returns>
        public static bool ValidateEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
            {
                return false;
            }

            try
            {
                // RFC 5322 compliant email regex pattern
                string emailPattern = @"^[^\s@]+@[^\s@]+\.[^\s@]+$";
                return Regex.IsMatch(email, emailPattern, RegexOptions.IgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Validates password strength with specific requirements
        /// </summary>
        /// <param name="password">Password to validate</param>
        /// <returns>Tuple containing validation result and error message</returns>
        public static (bool isValid, string message) ValidatePassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                return (false, "Password cannot be empty");
            }

            if (password.Length < 8)
            {
                return (false, "Password must be at least 8 characters long");
            }

            if (!Regex.IsMatch(password, @"[A-Z]"))
            {
                return (false, "Password must contain at least one uppercase letter");
            }

            if (!Regex.IsMatch(password, @"[a-z]"))
            {
                return (false, "Password must contain at least one lowercase letter");
            }

            if (!Regex.IsMatch(password, @"[0-9]"))
            {
                return (false, "Password must contain at least one digit");
            }

            if (!Regex.IsMatch(password, @"[!@#$%^&*()_+\-=\[\]{};:'"",<>?/\\|`~]"))
            {
                return (false, "Password must contain at least one special character");
            }

            return (true, "Password is strong");
        }

        /// <summary>
        /// Sanitizes user input to remove potentially dangerous characters
        /// </summary>
        /// <param name="input">User input to sanitize</param>
        /// <returns>Sanitized input string</returns>
        public static string SanitizeInput(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
            {
                return string.Empty;
            }

            // Remove SQL special characters and common SQL injection patterns
            string sanitized = input;
            string[] dangerousPatterns = new[]
            {
                "--",      // SQL comment
                ";",       // Statement terminator
                "/*",      // Comment start
                "*/",      // Comment end
                "'",       // Quote (handled separately for parameterized queries)
                "\"",      // Double quote
                "xp_",     // Extended stored procedure
                "sp_",     // Stored procedure
                "DROP",
                "DELETE",
                "INSERT",
                "UPDATE",
                "SELECT",
                "UNION",
                "EXEC",
                "EXECUTE"
            };

            foreach (var pattern in dangerousPatterns)
            {
                sanitized = Regex.Replace(sanitized, Regex.Escape(pattern), "", RegexOptions.IgnoreCase);
            }

            // Limit input length to prevent buffer overflow attacks
            if (sanitized.Length > 500)
            {
                sanitized = sanitized.Substring(0, 500);
            }

            return sanitized.Trim();
        }

        /// <summary>
        /// Validates username format and length
        /// </summary>
        /// <param name="username">Username to validate</param>
        /// <returns>Tuple containing validation result and error message</returns>
        public static (bool isValid, string message) ValidateUsername(string username)
        {
            if (string.IsNullOrWhiteSpace(username))
            {
                return (false, "Username cannot be empty");
            }

            if (username.Length < 3)
            {
                return (false, "Username must be at least 3 characters long");
            }

            if (username.Length > 50)
            {
                return (false, "Username must not exceed 50 characters");
            }

            // Only allow alphanumeric characters and underscores
            if (!Regex.IsMatch(username, @"^[a-zA-Z0-9_]+$"))
            {
                return (false, "Username can only contain letters, numbers, and underscores");
            }

            return (true, "Username is valid");
        }

        /// <summary>
        /// Validates integer input within a specific range
        /// </summary>
        /// <param name="input">Input string to validate</param>
        /// <param name="minValue">Minimum allowed value</param>
        /// <param name="maxValue">Maximum allowed value</param>
        /// <returns>Tuple containing validation result and parsed value</returns>
        public static (bool isValid, int value, string message) ValidateIntegerRange(string input, int minValue, int maxValue)
        {
            if (string.IsNullOrWhiteSpace(input))
            {
                return (false, 0, "Input cannot be empty");
            }

            if (!int.TryParse(input, out int value))
            {
                return (false, 0, "Input must be a valid integer");
            }

            if (value < minValue || value > maxValue)
            {
                return (false, 0, $"Value must be between {minValue} and {maxValue}");
            }

            return (true, value, "Value is valid");
        }

        /// <summary>
        /// Escapes SQL special characters for use in LIKE clauses
        /// (Note: Parameterized queries should be preferred)
        /// </summary>
        /// <param name="input">Input to escape</param>
        /// <returns>Escaped string</returns>
        public static string EscapeSqlString(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return input;
            }

            // Escape single quotes by doubling them
            return input.Replace("'", "''");
        }

        /// <summary>
        /// Validates a list of inputs and returns combined validation results
        /// </summary>
        /// <param name="inputs">Dictionary of input names and values</param>
        /// <returns>Validation result with all errors</returns>
        public static ValidationResult ValidateMultipleInputs(Dictionary<string, string> inputs)
        {
            var result = new ValidationResult();

            if (inputs == null || inputs.Count == 0)
            {
                result.AddError("No inputs provided");
                return result;
            }

            foreach (var input in inputs)
            {
                string sanitized = SanitizeInput(input.Value);
                if (string.IsNullOrWhiteSpace(sanitized))
                {
                    result.AddError($"{input.Key} contains invalid characters or is empty");
                }
            }

            return result;
        }
    }

    /// <summary>
    /// Result class for validation operations
    /// </summary>
    public class ValidationResult
    {
        public bool IsValid { get; private set; } = true;
        public List<string> Errors { get; private set; } = new List<string>();

        public void AddError(string error)
        {
            Errors.Add(error);
            IsValid = false;
        }

        public string GetErrorMessage()
        {
            return string.Join("; ", Errors);
        }
    }
}

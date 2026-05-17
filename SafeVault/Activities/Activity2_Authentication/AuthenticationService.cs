using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace SafeVault.Activities.Activity2_Authentication
{
    /// <summary>
    /// Activity 2: Authentication Service
    /// 
    /// Implements secure authentication mechanisms including:
    /// - Password hashing using PBKDF2
    /// - Secure password verification
    /// - Authentication token generation
    /// </summary>
    public class AuthenticationService
    {
        private const int SaltSize = 16; // 128 bits
        private const int KeySize = 32; // 256 bits
        private const int Iterations = 10000; // PBKDF2 iterations

        /// <summary>
        /// Hashes a password using PBKDF2 algorithm
        /// </summary>
        /// <param name="password">Plain text password</param>
        /// <returns>Hashed password with salt</returns>
        public string HashPassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                throw new ArgumentException("Password cannot be empty");
            }

            // Generate random salt
            using (var rng = new RNGCryptoServiceProvider())
            {
                byte[] salt = new byte[SaltSize];
                rng.GetBytes(salt);

                // Hash password using PBKDF2
                var pbkdf2 = new Rfc2898DeriveBytes(
                    password,
                    salt,
                    Iterations,
                    HashAlgorithmName.SHA256);

                byte[] key = pbkdf2.GetBytes(KeySize);

                // Combine salt and hash
                byte[] hashBytes = new byte[SaltSize + KeySize];
                Array.Copy(salt, 0, hashBytes, 0, SaltSize);
                Array.Copy(key, 0, hashBytes, SaltSize, KeySize);

                // Convert to Base64 for storage
                return Convert.ToBase64String(hashBytes);
            }
        }

        /// <summary>
        /// Verifies a password against a hash
        /// </summary>
        /// <param name="password">Plain text password to verify</param>
        /// <param name="hash">Stored hash</param>
        /// <returns>True if password matches, false otherwise</returns>
        public bool VerifyPassword(string password, string hash)
        {
            if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(hash))
            {
                return false;
            }

            try
            {
                // Extract salt and hash from stored value
                byte[] hashBytes = Convert.FromBase64String(hash);

                // Extract salt
                byte[] salt = new byte[SaltSize];
                Array.Copy(hashBytes, 0, salt, 0, SaltSize);

                // Hash the provided password with the same salt
                var pbkdf2 = new Rfc2898DeriveBytes(
                    password,
                    salt,
                    Iterations,
                    HashAlgorithmName.SHA256);

                byte[] key = pbkdf2.GetBytes(KeySize);

                // Compare the hashes
                for (int i = 0; i < KeySize; i++)
                {
                    if (hashBytes[i + SaltSize] != key[i])
                    {
                        return false;
                    }
                }

                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Generates a secure random token for session management
        /// </summary>
        /// <returns>Random token string</returns>
        public string GenerateSecureToken()
        {
            using (var rng = new RNGCryptoServiceProvider())
            {
                byte[] tokenData = new byte[32];
                rng.GetBytes(tokenData);
                return Convert.ToBase64String(tokenData);
            }
        }

        /// <summary>
        /// Validates authentication credentials
        /// </summary>
        /// <param name="username">Username to validate</param>
        /// <param name="password">Password to validate</param>
        /// <returns>Authentication result</returns>
        public AuthenticationResult AuthenticateUser(string username, string password, string storedHash)
        {
            var result = new AuthenticationResult();

            // Validate input
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            {
                result.IsAuthenticated = false;
                result.ErrorMessage = "Username and password are required";
                return result;
            }

            // Verify password
            if (!VerifyPassword(password, storedHash))
            {
                result.IsAuthenticated = false;
                result.ErrorMessage = "Invalid username or password";
                return result;
            }

            // Generate session token
            result.IsAuthenticated = true;
            result.Token = GenerateSecureToken();
            result.TokenExpiryTime = DateTime.UtcNow.AddHours(24);

            return result;
        }
    }

    /// <summary>
    /// Authentication result class
    /// </summary>
    public class AuthenticationResult
    {
        public bool IsAuthenticated { get; set; }
        public string Token { get; set; }
        public DateTime TokenExpiryTime { get; set; }
        public string ErrorMessage { get; set; }
    }
}

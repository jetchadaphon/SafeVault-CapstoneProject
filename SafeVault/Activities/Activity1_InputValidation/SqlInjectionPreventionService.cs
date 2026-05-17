using System;
using System.Data;
using System.Data.SqlClient;
using System.Collections.Generic;

namespace SafeVault.Activities.Activity1_InputValidation
{
    /// <summary>
    /// SQL Injection Prevention Service
    /// 
    /// Demonstrates safe database queries using parameterized queries
    /// and protection against SQL injection attacks
    /// </summary>
    public class SqlInjectionPreventionService
    {
        private readonly string _connectionString;

        public SqlInjectionPreventionService(string connectionString)
        {
            _connectionString = connectionString;
        }

        /// <summary>
        /// ❌ VULNERABLE - Example of SQL Injection vulnerability
        /// DO NOT USE THIS METHOD IN PRODUCTION
        /// </summary>
        /// <param name="username">User input - VULNERABLE</param>
        /// <returns>User data (vulnerable)</returns>
        [Obsolete("This method is vulnerable to SQL injection. Use GetUserSecureAsync instead.")]
        public string GetUserVulnerable(string username)
        {
            // VULNERABLE: Direct string concatenation
            string query = "SELECT * FROM Users WHERE Username = '" + username + "'";
            return query;
        }

        /// <summary>
        /// ✅ SECURE - Example of SQL injection prevention using parameterized queries
        /// </summary>
        /// <param name="userId">User ID to lookup</param>
        /// <returns>User information safely retrieved from database</returns>
        public User GetUserSecure(int userId)
        {
            User user = null;

            try
            {
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    // Use parameterized query - the gold standard for SQL injection prevention
                    string query = "SELECT UserId, Username, Email, RoleId FROM Users WHERE UserId = @UserId";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        // Add parameters instead of string concatenation
                        command.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;

                        connection.Open();
                        using (SqlDataReader reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                user = new User
                                {
                                    UserId = (int)reader["UserId"],
                                    Username = reader["Username"].ToString(),
                                    Email = reader["Email"].ToString(),
                                    RoleId = (int)reader["RoleId"]
                                };
                            }
                        }
                    }
                }
            }
            catch (SqlException ex)
            {
                throw new Exception("Database error occurred: " + ex.Message);
            }

            return user;
        }

        /// <summary>
        /// Safely searches for users by username using parameterized queries
        /// </summary>
        /// <param name="username">Username to search (automatically sanitized)</param>
        /// <returns>List of matching users</returns>
        public List<User> SearchUsersByUsername(string username)
        {
            var users = new List<User>();

            try
            {
                // First, validate and sanitize input
                string sanitizedUsername = InputValidator.SanitizeInput(username);
                if (string.IsNullOrWhiteSpace(sanitizedUsername))
                {
                    throw new ArgumentException("Invalid username provided");
                }

                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    // Use parameterized query with LIKE operator
                    string query = "SELECT UserId, Username, Email, RoleId FROM Users WHERE Username LIKE @Username";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        // Parameters are always safe - no string concatenation
                        command.Parameters.Add("@Username", SqlDbType.NVarChar, 50).Value = "%" + sanitizedUsername + "%";

                        connection.Open();
                        using (SqlDataReader reader = command.ExecuteReader())
                        {
                            while (reader.Read())
                            {
                                users.Add(new User
                                {
                                    UserId = (int)reader["UserId"],
                                    Username = reader["Username"].ToString(),
                                    Email = reader["Email"].ToString(),
                                    RoleId = (int)reader["RoleId"]
                                });
                            }
                        }
                    }
                }
            }
            catch (SqlException ex)
            {
                throw new Exception("Database error occurred: " + ex.Message);
            }

            return users;
        }

        /// <summary>
        /// Safely creates a new user with validated input
        /// </summary>
        /// <param name="username">Username (validated)</param>
        /// <param name="email">Email (validated)</param>
        /// <param name="passwordHash">Hashed password</param>
        /// <param name="roleId">User role ID</param>
        /// <returns>Newly created user ID</returns>
        public int CreateUserSecure(string username, string email, string passwordHash, int roleId)
        {
            // Validate inputs first
            var usernameValidation = InputValidator.ValidateUsername(username);
            if (!usernameValidation.isValid)
            {
                throw new ArgumentException(usernameValidation.message);
            }

            if (!InputValidator.ValidateEmail(email))
            {
                throw new ArgumentException("Invalid email format");
            }

            try
            {
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    // Use parameterized INSERT query
                    string query = @"INSERT INTO Users (Username, Email, PasswordHash, RoleId, CreatedAt) 
                                     VALUES (@Username, @Email, @PasswordHash, @RoleId, @CreatedAt);
                                     SELECT CAST(SCOPE_IDENTITY() as int)";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        // All inputs are parameters - completely protected
                        command.Parameters.Add("@Username", SqlDbType.NVarChar, 50).Value = username;
                        command.Parameters.Add("@Email", SqlDbType.NVarChar, 100).Value = email;
                        command.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 256).Value = passwordHash;
                        command.Parameters.Add("@RoleId", SqlDbType.Int).Value = roleId;
                        command.Parameters.Add("@CreatedAt", SqlDbType.DateTime).Value = DateTime.UtcNow;

                        connection.Open();
                        int newUserId = (int)command.ExecuteScalar();
                        return newUserId;
                    }
                }
            }
            catch (SqlException ex)
            {
                if (ex.Number == 2627) // Unique constraint violation
                {
                    throw new Exception("Username or email already exists");
                }
                throw new Exception("Database error occurred: " + ex.Message);
            }
        }

        /// <summary>
        /// Safely updates user information with parameterized query
        /// </summary>
        public bool UpdateUserSecure(int userId, string email, string fullName)
        {
            if (!InputValidator.ValidateEmail(email))
            {
                throw new ArgumentException("Invalid email format");
            }

            string sanitizedName = InputValidator.SanitizeInput(fullName);

            try
            {
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    string query = "UPDATE Users SET Email = @Email, FullName = @FullName WHERE UserId = @UserId";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        command.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
                        command.Parameters.Add("@Email", SqlDbType.NVarChar, 100).Value = email;
                        command.Parameters.Add("@FullName", SqlDbType.NVarChar, 200).Value = sanitizedName;

                        connection.Open();
                        int rowsAffected = command.ExecuteNonQuery();
                        return rowsAffected > 0;
                    }
                }
            }
            catch (SqlException ex)
            {
                throw new Exception("Database error occurred: " + ex.Message);
            }
        }

        /// <summary>
        /// Safely deletes a user by ID
        /// </summary>
        public bool DeleteUserSecure(int userId)
        {
            try
            {
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    string query = "DELETE FROM Users WHERE UserId = @UserId";

                    using (SqlCommand command = new SqlCommand(query, connection))
                    {
                        command.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;

                        connection.Open();
                        int rowsAffected = command.ExecuteNonQuery();
                        return rowsAffected > 0;
                    }
                }
            }
            catch (SqlException ex)
            {
                throw new Exception("Database error occurred: " + ex.Message);
            }
        }
    }

    /// <summary>
    /// User model class
    /// </summary>
    public class User
    {
        public int UserId { get; set; }
        public string Username { get; set; }
        public string Email { get; set; }
        public int RoleId { get; set; }
        public DateTime CreatedAt { get; set; }
    }
}

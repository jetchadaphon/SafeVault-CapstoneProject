using System;
using System.Collections.Generic;
using Xunit;
using SafeVault.Activities.Activity1_InputValidation;
using SafeVault.Activities.Activity2_Authentication;
using SafeVault.Activities.Activity3_SecurityFixes;

namespace SafeVault.Tests
{
    /// <summary>
    /// Security Tests for SafeVault Application
    /// 
    /// These tests verify that all security fixes are working correctly:
    /// - Input validation prevents malicious input
    /// - SQL injection is prevented
    /// - XSS attacks are mitigated
    /// - Authentication and authorization work as expected
    /// </summary>
    public class SecurityTests
    {
        // ============================================================
        // ACTIVITY 1: INPUT VALIDATION TESTS
        // ============================================================

        [Fact]
        public void ValidateEmail_WithValidEmail_ReturnsTrue()
        {
            // Arrange
            string validEmail = "user@example.com";

            // Act
            bool result = InputValidator.ValidateEmail(validEmail);

            // Assert
            Assert.True(result);
        }

        [Theory]
        [InlineData("invalid.email")]
        [InlineData("@example.com")]
        [InlineData("user@")]
        [InlineData("")]
        public void ValidateEmail_WithInvalidEmail_ReturnsFalse(string invalidEmail)
        {
            // Act
            bool result = InputValidator.ValidateEmail(invalidEmail);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void ValidatePassword_WithStrongPassword_ReturnsValid()
        {
            // Arrange
            string strongPassword = "SecurePass123!@#";

            // Act
            var result = InputValidator.ValidatePassword(strongPassword);

            // Assert
            Assert.True(result.isValid);
        }

        [Theory]
        [InlineData("weak")]  // Too short and missing requirements
        [InlineData("NoDigits!")]  // Missing digits
        [InlineData("nouppercaseanddigits1")]  // Missing uppercase
        [InlineData("NOLOWERCASE123!")]  // Missing lowercase
        public void ValidatePassword_WithWeakPassword_ReturnsFalse(string weakPassword)
        {
            // Act
            var result = InputValidator.ValidatePassword(weakPassword);

            // Assert
            Assert.False(result.isValid);
        }

        [Fact]
        public void SanitizeInput_RemovesSqlKeywords_ReturnsCleanInput()
        {
            // Arrange
            string maliciousInput = "'; DROP TABLE Users; --";

            // Act
            string sanitized = InputValidator.SanitizeInput(maliciousInput);

            // Assert
            Assert.DoesNotContain("DROP", sanitized);
            Assert.DoesNotContain("--", sanitized);
            Assert.DoesNotContain(";", sanitized);
        }

        [Fact]
        public void ValidateUsername_WithValidUsername_ReturnsTrue()
        {
            // Arrange
            string validUsername = "user_123";

            // Act
            var result = InputValidator.ValidateUsername(validUsername);

            // Assert
            Assert.True(result.isValid);
        }

        [Theory]
        [InlineData("ab")]  // Too short
        [InlineData("user name")]  // Contains space
        [InlineData("user@domain")]  // Contains invalid character
        [InlineData("a" + new string('a', 60))]  // Too long
        public void ValidateUsername_WithInvalidUsername_ReturnsFalse(string invalidUsername)
        {
            // Act
            var result = InputValidator.ValidateUsername(invalidUsername);

            // Assert
            Assert.False(result.isValid);
        }

        [Theory]
        [InlineData("42", 0, 100, true)]
        [InlineData("-5", -10, 10, true)]
        [InlineData("150", 0, 100, false)]  // Out of range
        [InlineData("abc", 0, 100, false)]  // Not a number
        public void ValidateIntegerRange_WithVariousInputs_ReturnsCorrectResult(
            string input, int min, int max, bool expectedValid)
        {
            // Act
            var result = InputValidator.ValidateIntegerRange(input, min, max);

            // Assert
            Assert.Equal(expectedValid, result.isValid);
        }

        // ============================================================
        // ACTIVITY 2: AUTHENTICATION TESTS
        // ============================================================

        [Fact]
        public void HashPassword_GeneratesDifferentHashForSamePassword()
        {
            // Arrange
            var authService = new AuthenticationService();
            string password = "SecurePass123!";

            // Act
            string hash1 = authService.HashPassword(password);
            string hash2 = authService.HashPassword(password);

            // Assert - Each hash should be different (due to random salt)
            Assert.NotEqual(hash1, hash2);
        }

        [Fact]
        public void VerifyPassword_WithCorrectPassword_ReturnsTrue()
        {
            // Arrange
            var authService = new AuthenticationService();
            string password = "SecurePass123!";
            string hash = authService.HashPassword(password);

            // Act
            bool result = authService.VerifyPassword(password, hash);

            // Assert
            Assert.True(result);
        }

        [Fact]
        public void VerifyPassword_WithIncorrectPassword_ReturnsFalse()
        {
            // Arrange
            var authService = new AuthenticationService();
            string password = "SecurePass123!";
            string wrongPassword = "WrongPassword123!";
            string hash = authService.HashPassword(password);

            // Act
            bool result = authService.VerifyPassword(wrongPassword, hash);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void GenerateSecureToken_GeneratesNonEmptyToken()
        {
            // Arrange
            var authService = new AuthenticationService();

            // Act
            string token = authService.GenerateSecureToken();

            // Assert
            Assert.NotNull(token);
            Assert.NotEmpty(token);
        }

        [Fact]
        public void GenerateSecureToken_GeneratesUniqueTokens()
        {
            // Arrange
            var authService = new AuthenticationService();

            // Act
            string token1 = authService.GenerateSecureToken();
            string token2 = authService.GenerateSecureToken();

            // Assert
            Assert.NotEqual(token1, token2);
        }

        // ============================================================
        // ACTIVITY 2: RBAC TESTS
        // ============================================================

        [Fact]
        public void AssignRoleToUser_AssignsValidRole_ReturnsTrue()
        {
            // Arrange
            var rbac = new RoleBasedAccessControl();
            int userId = 1;

            // Act
            bool result = rbac.AssignRoleToUser(userId, "Admin");

            // Assert
            Assert.True(result);
        }

        [Fact]
        public void AssignRoleToUser_AssignsInvalidRole_ReturnsFalse()
        {
            // Arrange
            var rbac = new RoleBasedAccessControl();
            int userId = 1;

            // Act
            bool result = rbac.AssignRoleToUser(userId, "InvalidRole");

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void UserHasPermission_AdminHasCreateUser_ReturnsTrue()
        {
            // Arrange
            var rbac = new RoleBasedAccessControl();
            int userId = 1;
            rbac.AssignRoleToUser(userId, "Admin");

            // Act
            bool result = rbac.UserHasPermission(userId, "CREATE_USER");

            // Assert
            Assert.True(result);
        }

        [Fact]
        public void UserHasPermission_GuestDoesNotHaveCreateUser_ReturnsFalse()
        {
            // Arrange
            var rbac = new RoleBasedAccessControl();
            int userId = 1;
            rbac.AssignRoleToUser(userId, "Guest");

            // Act
            bool result = rbac.UserHasPermission(userId, "CREATE_USER");

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void UserHasAllPermissions_WithValidPermissions_ReturnsTrue()
        {
            // Arrange
            var rbac = new RoleBasedAccessControl();
            int userId = 1;
            rbac.AssignRoleToUser(userId, "Admin");

            // Act
            bool result = rbac.UserHasAllPermissions(userId, "CREATE_USER", "DELETE_USER", "MANAGE_ROLES");

            // Assert
            Assert.True(result);
        }

        [Fact]
        public void UserHasAnyPermission_WithAtLeastOnePermission_ReturnsTrue()
        {
            // Arrange
            var rbac = new RoleBasedAccessControl();
            int userId = 1;
            rbac.AssignRoleToUser(userId, "Manager");

            // Act
            bool result = rbac.UserHasAnyPermission(userId, "INVALID_PERMISSION", "CREATE_USER", "ANOTHER_INVALID");

            // Assert
            Assert.True(result);
        }

        // ============================================================
        // ACTIVITY 3: SECURITY FIXES TESTS
        // ============================================================

        [Fact]
        public void GetSafeUserDisplayName_EncodesMaliciousScript()
        {
            // Arrange
            var securityFixes = new SafeVaultSecurityFixes("dummy_connection");
            string maliciousInput = "<script>alert('XSS')</script>";

            // Act
            string result = securityFixes.GetSafeUserDisplayName(maliciousInput);

            // Assert
            Assert.DoesNotContain("<script>", result);
            Assert.DoesNotContain("alert", result);
            Assert.Contains("&lt;", result);  // HTML encoded <
        }

        [Fact]
        public void GetSafeSearchResults_EncodesMaliciousInput()
        {
            // Arrange
            var securityFixes = new SafeVaultSecurityFixes("dummy_connection");
            string maliciousInput = "test<img src=x onerror='alert(1)'>";

            // Act
            string result = securityFixes.GetSafeSearchResults(maliciousInput);

            // Assert
            Assert.DoesNotContain("<img", result);
            Assert.Contains("&lt;", result);  // HTML encoded
        }

        [Fact]
        public void GetSafeErrorMessage_EncodesErrorOutput()
        {
            // Arrange
            var securityFixes = new SafeVaultSecurityFixes("dummy_connection");
            string userInput = "<svg onload='alert(1)'>";
            string errorDesc = "Invalid <tag>";

            // Act
            string result = securityFixes.GetSafeErrorMessage(userInput, errorDesc);

            // Assert
            Assert.DoesNotContain("onload=", result);
            Assert.Contains("&lt;", result);  // HTML encoded
        }

        [Theory]
        [InlineData(InputType.Email, "user@example.com", true)]
        [InlineData(InputType.Email, "invalid.email", false)]
        [InlineData(InputType.Username, "valid_user", true)]
        [InlineData(InputType.Username, "user@invalid", false)]
        [InlineData(InputType.Text, "normal text", true)]
        [InlineData(InputType.Text, "'; DROP TABLE--", false)]  // SQL injection
        public void ValidateInputComprehensive_WithVariousInputs_ReturnsCorrectValidation(
            InputType type, string input, bool expectedValid)
        {
            // Arrange
            var securityFixes = new SafeVaultSecurityFixes("dummy_connection");

            // Act
            var result = securityFixes.ValidateInputComprehensive(input, type);

            // Assert
            Assert.Equal(expectedValid, result.IsValid);
        }

        // ============================================================
        // INTEGRATION TESTS
        // ============================================================

        [Fact]
        public void FullAuthenticationFlow_WithValidCredentials_AuthenticationSucceeds()
        {
            // Arrange
            var authService = new AuthenticationService();
            string password = "SecurePass123!";
            string passwordHash = authService.HashPassword(password);

            // Act
            var result = authService.AuthenticateUser("testuser", password, passwordHash);

            // Assert
            Assert.True(result.IsAuthenticated);
            Assert.NotNull(result.Token);
            Assert.NotEmpty(result.Token);
        }

        [Fact]
        public void InputValidationAndSanitization_RemovesAllDangerousPatterns()
        {
            // Arrange
            var testInputs = new List<string>
            {
                "'; DROP TABLE Users; --",
                "admin' OR '1'='1",
                "1; DELETE FROM Users WHERE 1=1",
                "UNION SELECT * FROM Users"
            };

            // Act & Assert
            foreach (var input in testInputs)
            {
                string sanitized = InputValidator.SanitizeInput(input);
                Assert.DoesNotContain(";", sanitized);
                Assert.DoesNotContain("DROP", sanitized);
                Assert.DoesNotContain("DELETE", sanitized);
                Assert.DoesNotContain("UNION", sanitized);
            }
        }

        [Fact]
        public void XSSPrevention_HandlesAllCommonXSSVectors()
        {
            // Arrange
            var securityFixes = new SafeVaultSecurityFixes("dummy_connection");
            var xssVectors = new List<string>
            {
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert(1)>",
                "<svg onload=alert(1)>",
                "javascript:alert('XSS')",
                "<iframe src='javascript:alert(1)'>"
            };

            // Act & Assert
            foreach (var vector in xssVectors)
            {
                string safe = securityFixes.GetSafeUserDisplayName(vector);
                Assert.DoesNotContain("<", safe);
                Assert.DoesNotContain(">", safe);
                Assert.Contains("&lt;", safe);  // HTML encoded
            }
        }
    }

    /// <summary>
    /// Performance and Load Tests
    /// </summary>
    public class PerformanceSecurityTests
    {
        [Fact]
        public void PasswordHashing_UnderPerformanceThreshold()
        {
            // Arrange
            var authService = new AuthenticationService();
            var startTime = DateTime.UtcNow;

            // Act
            string hash = authService.HashPassword("SecurePass123!");
            var duration = DateTime.UtcNow - startTime;

            // Assert - Hashing should be slow enough for security but not too slow
            Assert.True(duration.TotalSeconds < 5, "Password hashing took too long");
        }

        [Fact]
        public void InputValidation_ProcessesQuickly()
        {
            // Arrange
            var startTime = DateTime.UtcNow;
            int iterations = 1000;

            // Act
            for (int i = 0; i < iterations; i++)
            {
                InputValidator.ValidateEmail("user@example.com");
            }
            var duration = DateTime.UtcNow - startTime;

            // Assert
            Assert.True(duration.TotalSeconds < 1, "Input validation is too slow");
        }
    }
}

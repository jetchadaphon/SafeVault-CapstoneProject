# SafeVault - Getting Started Guide

## Quick Start

### Prerequisites
- .NET 6.0 or higher
- Visual Studio 2022 or Visual Studio Code
- Git

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/[YourUsername]/SafeVault-CapstoneProject.git
   cd SafeVault-CapstoneProject
   ```

2. **Restore dependencies:**
   ```bash
   dotnet restore
   ```

3. **Run the tests:**
   ```bash
   dotnet test
   ```

### Project Structure

```
SafeVault/
├── Activities/
│   ├── Activity1_InputValidation/       # Input Validation & SQL Prevention
│   ├── Activity2_Authentication/        # Authentication & RBAC
│   └── Activity3_SecurityFixes/         # Security Vulnerability Fixes
├── Models/                              # Data models
├── Services/                            # Business logic services
└── Controllers/                         # API controllers (if applicable)

Tests/
└── SecurityTests.cs                     # 29+ comprehensive security tests

Documentation/
└── SUBMISSION_SUMMARY.md                # Detailed submission summary
```

### Key Features

✅ **SQL Injection Prevention** - Parameterized queries  
✅ **XSS Protection** - HTML encoding  
✅ **Secure Authentication** - PBKDF2 password hashing  
✅ **Authorization** - Role-Based Access Control (RBAC)  
✅ **Comprehensive Testing** - 29+ security test cases  

### Running Tests

```bash
# Run all tests
dotnet test

# Run specific test class
dotnet test --filter SafeVault.Tests.SecurityTests

# Run with verbose output
dotnet test -v detailed

# Generate test report
dotnet test --logger:"html;logfilename=test-results.html"
```

### Code Examples

#### Using Input Validation
```csharp
// Validate email
bool validEmail = InputValidator.ValidateEmail("user@example.com");

// Validate password strength
var passwordValidation = InputValidator.ValidatePassword("SecurePass123!@");

// Sanitize user input
string cleanInput = InputValidator.SanitizeInput(userInput);
```

#### Using SQL Injection Prevention
```csharp
var sqlService = new SqlInjectionPreventionService(connectionString);

// Safely query database with parameterized queries
var user = sqlService.GetUserSecure(userId);
var users = sqlService.SearchUsersByUsername("john");
```

#### Using Authentication
```csharp
var authService = new AuthenticationService();

// Hash password
string passwordHash = authService.HashPassword("UserPassword123!");

// Verify password
bool isCorrect = authService.VerifyPassword("UserPassword123!", storedHash);

// Authenticate user
var authResult = authService.AuthenticateUser(username, password, storedHash);
if (authResult.IsAuthenticated)
{
    string sessionToken = authResult.Token;
}
```

#### Using RBAC
```csharp
var rbac = new RoleBasedAccessControl();

// Assign role to user
rbac.AssignRoleToUser(userId: 1, roleName: "Admin");

// Check permissions
bool canDelete = rbac.UserHasPermission(userId: 1, permissionId: "DELETE_USER");

// Get all user permissions
var permissions = rbac.GetUserPermissions(userId: 1);
```

### Documentation

- **README.md** - Full project documentation
- **SUBMISSION_SUMMARY.md** - Detailed submission summary with vulnerability analysis
- **Inline Comments** - Security explanations in source code

### Troubleshooting

**Issue**: Tests not running
**Solution**: Ensure you have the latest .NET 6.0 SDK installed
```bash
dotnet --version
```

**Issue**: NuGet package restore fails
**Solution**: Clear NuGet cache and retry
```bash
dotnet nuget locals all --clear
dotnet restore
```

### Contributing

This is an educational project for Coursera. Please review the code and security implementations for learning purposes.

### Support

For questions, refer to the comprehensive documentation in README.md and inline code comments.

### License

Educational use for Coursera Microsoft Cybersecurity course.
